package token

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// IntentMandate represents the human user's or treasury officer's spending delegation (AP2-aligned).
type IntentMandate struct {
	MandateID         string   `json:"mandate_id"`
	UserID            string   `json:"user_id"`
	AgentID           string   `json:"agent_id"`
	MaxAmountMinor    int64    `json:"max_amount_minor"`
	Currency          string   `json:"currency"`
	AllowedMCCs       []string `json:"allowed_mccs"`
	AllowedMerchants  []string `json:"allowed_merchants,omitempty"`
	Rail              string   `json:"rail,omitempty"`
	FundingToken      string   `json:"funding_token,omitempty"`
	VendorAccountHash string   `json:"vendor_account_hash,omitempty"`
	InvoiceID         string   `json:"invoice_id,omitempty"`
	StandingAuthRef   string   `json:"standing_auth_ref,omitempty"`
	Iat               int64    `json:"iat"`
	Exp               int64    `json:"exp"`
}

// CartMandate locks the exact merchant/vendor, rail, invoice, and final total (AP2-aligned).
type CartMandate struct {
	CartID            string `json:"cart_id"`
	IntentMandateID   string `json:"intent_mandate_id"`
	IntentHash        string `json:"intent_hash"`
	MerchantID        string `json:"merchant_id"`
	MCC               string `json:"mcc"`
	TotalMinor        int64  `json:"total_minor"`
	Currency          string `json:"currency"`
	Rail              string `json:"rail,omitempty"`
	FundingToken      string `json:"funding_token,omitempty"`
	VendorAccountHash string `json:"vendor_account_hash,omitempty"`
	InvoiceID         string `json:"invoice_id,omitempty"`
	StandingAuthRef   string `json:"standing_auth_ref,omitempty"`
	Exp               int64  `json:"exp"`
}

type AP2Verifier struct {
	userPub     ed25519.PublicKey
	merchantPub ed25519.PublicKey
}

func NewAP2Verifier(userPub, merchantPub ed25519.PublicKey) *AP2Verifier {
	return &AP2Verifier{userPub: userPub, merchantPub: merchantPub}
}

func (v *AP2Verifier) VerifyMandateChain(rawIntent, rawCart string) (*IntentMandate, *CartMandate, error) {
	var intent IntentMandate
	if err := verifyAndDecode(rawIntent, v.userPub, &intent); err != nil {
		return nil, nil, errors.New("invalid intent mandate: " + err.Error())
	}
	if time.Now().Unix() > intent.Exp {
		return nil, nil, errors.New("intent mandate expired")
	}

	var cart CartMandate
	if err := verifyAndDecode(rawCart, v.merchantPub, &cart); err != nil {
		return nil, nil, errors.New("invalid cart mandate: " + err.Error())
	}
	if time.Now().Unix() > cart.Exp {
		return nil, nil, errors.New("cart mandate expired")
	}

	if cart.IntentMandateID != intent.MandateID {
		return nil, nil, errors.New("cart mandate does not match intent mandate ID")
	}
	sum := sha256.Sum256([]byte(rawIntent))
	if cart.IntentHash != hex.EncodeToString(sum[:]) {
		return nil, nil, errors.New("cart intent_hash mismatch (possible tampering)")
	}

	if err := ValidateIntentAgainstCart(&intent, &cart); err != nil {
		return nil, nil, err
	}

	return &intent, &cart, nil
}

// ValidateIntentAgainstCart enforces generic B2B and multi-rail constraints between IntentMandate and CartMandate.
func ValidateIntentAgainstCart(intent *IntentMandate, cart *CartMandate) error {
	if cart.TotalMinor <= 0 || cart.TotalMinor > intent.MaxAmountMinor {
		return errors.New("cart total exceeds intent mandate max_amount_minor")
	}
	if cart.Currency != intent.Currency {
		return errors.New("cart currency mismatch")
	}
	if len(intent.AllowedMCCs) > 0 && !slices.Contains(intent.AllowedMCCs, cart.MCC) {
		return errors.New("cart MCC not permitted by intent mandate")
	}
	if len(intent.AllowedMerchants) > 0 && !slices.Contains(intent.AllowedMerchants, cart.MerchantID) {
		return errors.New("cart merchant not permitted by intent mandate")
	}
	if intent.Rail != "" && cart.Rail != intent.Rail {
		return errors.New("payment rail mismatch")
	}
	if intent.FundingToken != "" && cart.FundingToken != intent.FundingToken {
		return errors.New("funding_token mismatch")
	}
	if intent.VendorAccountHash != "" && cart.VendorAccountHash != intent.VendorAccountHash {
		return errors.New("vendor_account_hash mismatch")
	}
	if intent.InvoiceID != "" && cart.InvoiceID != intent.InvoiceID {
		return errors.New("invoice_id mismatch")
	}
	if intent.StandingAuthRef != "" && cart.StandingAuthRef != "" && cart.StandingAuthRef != intent.StandingAuthRef {
		return errors.New("standing_auth_ref mismatch")
	}
	return nil
}

func verifyAndDecode(raw string, pub ed25519.PublicKey, out any) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 {
		return errors.New("malformed mandate format")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	if !ed25519.Verify(pub, []byte(parts[0]), sig) {
		return errors.New("signature verification failed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("invalid payload encoding")
	}
	return json.Unmarshal(payload, out)
}
