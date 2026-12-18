package mocks

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"agent-pay-proxy/internal/proxy"
	"agent-pay-proxy/internal/store"
)

type MockPSP struct {
	Latency   time.Duration
	FailNext  atomic.Bool
	CallCount atomic.Int32
}

func (m *MockPSP) Authorize(ctx context.Context, req proxy.PaymentRequest) (string, error) {
	m.CallCount.Add(1)
	if m.Latency > 0 {
		select {
		case <-time.After(m.Latency):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if m.FailNext.Load() {
		return "", errors.New("upstream processor 502 bad gateway")
	}
	return fmt.Sprintf("proc_ref_%d", time.Now().UnixNano()), nil
}

type MockReplayStore struct {
	mu           sync.Mutex
	keys         map[string]time.Time
	revoked      map[string]time.Time
	spend        map[string]int64
	SimulateDown atomic.Bool
}

func NewMockReplayStore() *MockReplayStore {
	return &MockReplayStore{
		keys:    make(map[string]time.Time),
		revoked: make(map[string]time.Time),
		spend:   make(map[string]int64),
	}
}

func (m *MockReplayStore) SetNX(ctx context.Context, key string, value any, expiration time.Duration) (bool, error) {
	if m.SimulateDown.Load() {
		return false, errors.New("redis: connection refused")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if exp, exists := m.keys[key]; exists && time.Now().Before(exp) {
		return false, nil
	}
	m.keys[key] = time.Now().Add(expiration)
	return true, nil
}

func (m *MockReplayStore) IsMandateRevoked(ctx context.Context, mandateID string) (bool, error) {
	if m.SimulateDown.Load() {
		return false, errors.New("redis: connection refused")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, exists := m.revoked[mandateID]
	return exists && time.Now().Before(exp), nil
}

func (m *MockReplayStore) RevokeMandate(ctx context.Context, mandateID string, ttl time.Duration) error {
	if m.SimulateDown.Load() {
		return errors.New("redis: connection refused")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revoked[mandateID] = time.Now().Add(ttl)
	return nil
}

func (m *MockReplayStore) ReserveCumulativeSpend(ctx context.Context, mandateID string, amountMinor, limitMinor int64, ttl time.Duration) (int64, bool, error) {
	if m.SimulateDown.Load() {
		return 0, false, errors.New("redis: connection refused")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.spend[mandateID]
	if current+amountMinor > limitMinor {
		return current, false, nil
	}
	m.spend[mandateID] = current + amountMinor
	return m.spend[mandateID], true, nil
}

func (m *MockReplayStore) ReleaseCumulativeSpend(ctx context.Context, mandateID string, amountMinor int64) error {
	if m.SimulateDown.Load() {
		return errors.New("redis: connection refused")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.spend[mandateID] -= amountMinor
	if m.spend[mandateID] < 0 {
		m.spend[mandateID] = 0
	}
	return nil
}

func (m *MockReplayStore) GetCumulativeSpend(ctx context.Context, mandateID string) (int64, error) {
	if m.SimulateDown.Load() {
		return 0, errors.New("redis: connection refused")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.spend[mandateID], nil
}

type MockLedgerStore struct {
	mu           sync.Mutex
	records      map[string]*store.IdempotencyRecord
	singleUseJTI map[string]bool
	Audits       []store.AuditEvent
	SimulateDown atomic.Bool
}

func NewMockLedgerStore() *MockLedgerStore {
	return &MockLedgerStore{
		records:      make(map[string]*store.IdempotencyRecord),
		singleUseJTI: make(map[string]bool),
	}
}

func (m *MockLedgerStore) TryLockIdempotency(ctx context.Context, key, jti, mandateID string, isStanding bool, agentID, intentHash string) (*store.IdempotencyRecord, bool, error) {
	if m.SimulateDown.Load() {
		return nil, false, errors.New("postgres: connection refused")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec, exists := m.records[key]; exists {
		return rec, false, nil
	}
	if !isStanding {
		if m.singleUseJTI[jti] {
			return nil, false, store.ErrTokenAlreadyConsumed
		}
		m.singleUseJTI[jti] = true
	}
	m.records[key] = &store.IdempotencyRecord{Key: key, Status: "PENDING"}
	return nil, true, nil
}

func (m *MockLedgerStore) CompleteIdempotency(ctx context.Context, key, status string, httpStatus int, body []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec, exists := m.records[key]; exists {
		rec.Status = status
		rec.HTTPStatus = httpStatus
		rec.ResponseBody = body
	}
	return nil
}

func (m *MockLedgerStore) AppendAudit(ctx context.Context, ev store.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ev.SettlementStatus == "" {
		if ev.Verdict == "ALLOW" {
			ev.SettlementStatus = "SUBMITTED"
		} else {
			ev.SettlementStatus = "N/A"
		}
	}
	m.Audits = append(m.Audits, ev)
	return nil
}

func (m *MockLedgerStore) UpdateSettlementStatus(ctx context.Context, pspRef, status, reason string) error {
	if m.SimulateDown.Load() {
		return errors.New("postgres: connection refused")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.Audits {
		if m.Audits[i].PSPReference == pspRef && m.Audits[i].SettlementStatus == "SUBMITTED" {
			m.Audits[i].SettlementStatus = status
			m.Audits[i].SettlementReason = reason
			return nil
		}
	}
	return store.ErrAuditRecordNotFound
}
