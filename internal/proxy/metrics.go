package proxy

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	AuthDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "proxy_auth_duration_seconds",
		Help:    "Latency of payment authorization requests.",
		Buckets: []float64{0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25},
	}, []string{"verdict"})

	AuthDecisions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "proxy_auth_decisions_total",
		Help: "Total authorization decisions by verdict.",
	}, []string{"verdict"})

	DependencyErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "proxy_dependency_errors_total",
		Help: "Total errors from downstream dependencies.",
	}, []string{"dependency"})

	SettlementEvents = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "proxy_settlement_events_total",
		Help: "Total async settlement webhook updates by status.",
	}, []string{"status"})
)
