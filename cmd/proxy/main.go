package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"agent-pay-proxy/internal/mcpserver"
	"agent-pay-proxy/internal/proxy"
	"agent-pay-proxy/internal/store"
	"agent-pay-proxy/internal/token"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
)

func main() {
	stdioMode := flag.Bool("stdio", false, "run MCP server over stdio instead of HTTP")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pgURL := envOrDefault("DATABASE_URL", "postgres://proxy:proxy_dev_password@localhost:5432/agent_pay?sslmode=disable")
	redisAddr := envOrDefault("REDIS_ADDR", "localhost:6379")
	webhookSecret := os.Getenv("WEBHOOK_SECRET")

	pool, err := pgxpool.New(ctx, pgURL)
	if err != nil {
		logger.Error("postgres connect failed", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	rdb := redis.NewClient(&redis.Options{Addr: redisAddr})
	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Error("redis connect failed", "err", err)
		os.Exit(1)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		logger.Error("ed25519 keygen failed", "err", err)
		os.Exit(1)
	}
	tokMgr := token.NewManager(pub, priv)

	pgStore := store.NewPostgresStore(pool)
	redisAdapter := &store.RedisReplayAdapter{Client: rdb}

	h := &proxy.Handler{
		Redis:  redisAdapter,
		Store:  pgStore,
		Tokens: tokMgr,
		// Generic, processor-agnostic execution stub; swap in any payment rail adapter here.
		CallPSP: func(ctx context.Context, req proxy.PaymentRequest) (string, error) {
			rail := req.Rail
			if rail == "" {
				rail = "GENERIC"
			}
			return fmt.Sprintf("proc_%s_%d", rail, time.Now().UnixNano()), nil
		},
	}

	mcpSrv := mcpserver.NewServer(h)

	if *stdioMode {
		logger.Info("starting agent-pay-proxy MCP server over stdio")
		if err := mcpSrv.Run(ctx, &mcp.StdioTransport{}); err != nil {
			logger.Error("mcp stdio error", "err", err)
			os.Exit(1)
		}
		return
	}

	wh := &proxy.WebhookHandler{
		Store: pgStore,
		Auth:  &proxy.HMACWebhookAuthenticator{Secret: []byte(webhookSecret)},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/authorize", h.Authorize)
	mux.HandleFunc("POST /v1/approvals/mint", h.ApproveOverLimit)
	mux.HandleFunc("POST /v1/webhooks/settlement", wh.HandleSettlement)
	mux.Handle("GET /metrics", promhttp.Handler())

	// Streamable HTTP MCP transport exposing pay_invoice and check_mandate_status
	mcpHTTP := mcp.NewStreamableHTTPHandler(func(_ *http.Request) *mcp.Server {
		return mcpSrv
	}, nil)
	mux.Handle("/mcp", mcpHTTP)

	mux.HandleFunc("POST /v1/mandates/{mandate_id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		mandateID := r.PathValue("mandate_id")
		if mandateID == "" {
			http.Error(w, "missing mandate_id", http.StatusBadRequest)
			return
		}
		if err := redisAdapter.RevokeMandate(r.Context(), mandateID, 24*time.Hour); err != nil {
			http.Error(w, "failed to revoke mandate", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "revoked", "mandate_id": mandateID})
	})

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})

	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		pCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(pCtx); err != nil {
			proxy.DependencyErrors.WithLabelValues("postgres").Inc()
			http.Error(w, "postgres unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := rdb.Ping(pCtx).Err(); err != nil {
			proxy.DependencyErrors.WithLabelValues("redis").Inc()
			http.Error(w, "redis unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ready"}`))
	})

	mux.HandleFunc("POST /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		var claims token.ScopedClaims
		if err := json.NewDecoder(r.Body).Decode(&claims); err != nil {
			http.Error(w, "invalid claims", http.StatusBadRequest)
			return
		}
		now := time.Now().Unix()
		if claims.Iat == 0 {
			claims.Iat = now
		}
		if claims.Exp == 0 {
			claims.Exp = now + 300
		}
		raw, err := tokMgr.Mint(claims)
		if err != nil {
			http.Error(w, "mint failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": raw})
	})

	srv := &http.Server{
		Addr:         envOrDefault("PORT", ":8080"),
		Handler:      logMiddleware(mux),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		logger.Info("starting agent-pay-proxy", "addr", srv.Addr, "mcp_endpoint", "/mcp")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("forced shutdown", "err", err)
	}
	logger.Info("shutdown complete")
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("http_request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"idempotency_key", r.Header.Get("Idempotency-Key"),
		)
	})
}

func envOrDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
