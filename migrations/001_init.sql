-- Idempotency state machine to prevent double-charging on agent retries
CREATE TABLE idempotency_records (
    idempotency_key   TEXT PRIMARY KEY,
    jti               TEXT NOT NULL,
    mandate_id        TEXT NOT NULL DEFAULT '',
    is_standing       BOOLEAN NOT NULL DEFAULT FALSE,
    agent_id          TEXT NOT NULL,
    intent_hash       TEXT NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('PENDING', 'AUTHORIZED', 'FAILED', 'APPROVAL_REQUIRED')),
    http_status       INT,
    response_body     JSONB,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enforce strict single-use JTI uniqueness for non-standing tokens,
-- while allowing standing mandates to process multiple invoices up to cumulative spend.
CREATE UNIQUE INDEX idx_idempotency_single_use_jti
ON idempotency_records (jti)
WHERE is_standing = FALSE;

-- Append-only ledger for chargeback, B2B reconciliation, and regulatory dispute resolution
CREATE TABLE dispute_audit_log (
    event_id            BIGSERIAL PRIMARY KEY,
    jti                 TEXT NOT NULL,
    mandate_id          TEXT NOT NULL DEFAULT '',
    agent_id            TEXT NOT NULL,
    user_id             TEXT NOT NULL,
    intent_hash         TEXT NOT NULL,
    merchant_id         TEXT NOT NULL,
    mcc                 TEXT NOT NULL,
    amount_minor        BIGINT NOT NULL,
    currency            CHAR(3) NOT NULL,
    rail                TEXT NOT NULL DEFAULT '',
    funding_token       TEXT NOT NULL DEFAULT '',
    vendor_account_hash TEXT NOT NULL DEFAULT '',
    invoice_id          TEXT NOT NULL DEFAULT '',
    standing_auth_ref   TEXT NOT NULL DEFAULT '',
    verdict             TEXT NOT NULL CHECK (verdict IN (
                            'ALLOW',
                            'DENY_POLICY',
                            'DENY_REPLAY',
                            'DENY_EXPIRED',
                            'DENY_REVOKED',
                            'APPROVAL_REQUIRED'
                        )),
    reason              TEXT,
    psp_reference       TEXT,
    settlement_status   TEXT NOT NULL DEFAULT 'N/A' CHECK (settlement_status IN ('N/A', 'SUBMITTED', 'SETTLED', 'RETURNED')),
    settlement_reason   TEXT NOT NULL DEFAULT '',
    settled_at          TIMESTAMPTZ,
    recorded_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_psp_reference ON dispute_audit_log (psp_reference) WHERE psp_reference IS NOT NULL AND psp_reference <> '';
CREATE INDEX idx_audit_mandate_id ON dispute_audit_log (mandate_id) WHERE mandate_id <> '';

-- Prevent deletes and immutable field mutations; allow ONLY async settlement status transitions
-- from SUBMITTED -> SETTLED or RETURNED.
CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'dispute_audit_log is append-only (deletes prohibited)';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF OLD.settlement_status = 'SUBMITTED'
           AND NEW.settlement_status IN ('SETTLED', 'RETURNED')
           AND OLD.event_id = NEW.event_id
           AND OLD.jti = NEW.jti
           AND OLD.mandate_id = NEW.mandate_id
           AND OLD.agent_id = NEW.agent_id
           AND OLD.user_id = NEW.user_id
           AND OLD.intent_hash = NEW.intent_hash
           AND OLD.merchant_id = NEW.merchant_id
           AND OLD.mcc = NEW.mcc
           AND OLD.amount_minor = NEW.amount_minor
           AND OLD.currency = NEW.currency
           AND OLD.rail = NEW.rail
           AND OLD.funding_token = NEW.funding_token
           AND OLD.vendor_account_hash = NEW.vendor_account_hash
           AND OLD.invoice_id = NEW.invoice_id
           AND OLD.standing_auth_ref = NEW.standing_auth_ref
           AND OLD.verdict = NEW.verdict
           AND OLD.reason IS NOT DISTINCT FROM NEW.reason
           AND OLD.psp_reference IS NOT DISTINCT FROM NEW.psp_reference
           AND OLD.recorded_at = NEW.recorded_at
        THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'dispute_audit_log is append-only (only SUBMITTED -> SETTLED/RETURNED transitions allowed)';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_no_audit_mutation
BEFORE UPDATE OR DELETE ON dispute_audit_log
FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();
