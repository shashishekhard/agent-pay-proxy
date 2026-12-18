package store

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// reserveSpendLua atomically checks whether current_spend + amount <= limit.
// If within budget, it increments the counter and sets TTL if not already set.
// Returns {current_or_new_total, allowed_flag (1 or 0)}.
var reserveSpendLua = redis.NewScript(`
local key = KEYS[1]
local amount = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])

local current = tonumber(redis.call('GET', key) or '0')
if current + amount > limit then
    return {current, 0}
end

local updated = redis.call('INCRBY', key, amount)
if ttl > 0 and redis.call('TTL', key) < 0 then
    redis.call('EXPIRE', key, ttl)
end
return {updated, 1}
`)

// releaseSpendLua safely rolls back reserved spend if a downstream payment rail fails.
var releaseSpendLua = redis.NewScript(`
local key = KEYS[1]
local amount = tonumber(ARGV[1])
local current = tonumber(redis.call('GET', key) or '0')
local updated = current - amount
if updated < 0 then
    updated = 0
end
redis.call('SET', key, updated, 'KEEPTTL')
return updated
`)

type RedisReplayAdapter struct {
	Client *redis.Client
}

func (r *RedisReplayAdapter) SetNX(ctx context.Context, key string, value any, expiration time.Duration) (bool, error) {
	return r.Client.SetNX(ctx, key, value, expiration).Result()
}

func (r *RedisReplayAdapter) IsMandateRevoked(ctx context.Context, mandateID string) (bool, error) {
	n, err := r.Client.Exists(ctx, "revoked:mandate:"+mandateID).Result()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (r *RedisReplayAdapter) RevokeMandate(ctx context.Context, mandateID string, ttl time.Duration) error {
	return r.Client.Set(ctx, "revoked:mandate:"+mandateID, "1", ttl).Err()
}

func (r *RedisReplayAdapter) ReserveCumulativeSpend(ctx context.Context, mandateID string, amountMinor, limitMinor int64, ttl time.Duration) (int64, bool, error) {
	ttlSeconds := int64(ttl.Seconds())
	if ttlSeconds < 60 {
		ttlSeconds = 60
	}
	res, err := reserveSpendLua.Run(ctx, r.Client, []string{"spend:mandate:" + mandateID}, amountMinor, limitMinor, ttlSeconds).Int64Slice()
	if err != nil {
		return 0, false, err
	}
	if len(res) != 2 {
		return 0, false, errors.New("unexpected redis lua response")
	}
	return res[0], res[1] == 1, nil
}

func (r *RedisReplayAdapter) ReleaseCumulativeSpend(ctx context.Context, mandateID string, amountMinor int64) error {
	return releaseSpendLua.Run(ctx, r.Client, []string{"spend:mandate:" + mandateID}, amountMinor).Err()
}

func (r *RedisReplayAdapter) GetCumulativeSpend(ctx context.Context, mandateID string) (int64, error) {
	val, err := r.Client.Get(ctx, "spend:mandate:"+mandateID).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	return val, err
}
