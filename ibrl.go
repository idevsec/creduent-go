package creduent

import (
	"sync"
	"time"
)

// IdentityRateLimiter implements CREDUENT-008 Identity-Based Rate Limiting (IBRL).
type IdentityRateLimiter struct {
	mu           sync.Mutex
	anonymousRPM int
	verifiedRPM  int
	trustedRPM   int
	window       time.Duration
	buckets      map[string][]time.Time
}

// NewIdentityRateLimiter creates a thread-safe sliding-window IBRL limiter.
func NewIdentityRateLimiter(anonymousRPM, verifiedRPM, trustedRPM int) *IdentityRateLimiter {
	if anonymousRPM <= 0 {
		anonymousRPM = 10
	}
	if verifiedRPM <= 0 {
		verifiedRPM = 120
	}
	if trustedRPM <= 0 {
		trustedRPM = 600
	}
	return &IdentityRateLimiter{
		anonymousRPM: anonymousRPM,
		verifiedRPM:  verifiedRPM,
		trustedRPM:   trustedRPM,
		window:       time.Minute,
		buckets:      make(map[string][]time.Time),
	}
}

// Allow checks whether key at trustLevel ("unverified", "verified", "trusted") is within rate limits.
func (l *IdentityRateLimiter) Allow(key, trustLevel string) (bool, int) {
	limit := l.anonymousRPM
	switch trustLevel {
	case "verified":
		limit = l.verifiedRPM
	case "trusted":
		limit = l.trustedRPM
	}

	now := time.Now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	stamps := l.buckets[key]
	kept := stamps[:0]
	for _, t := range stamps {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		l.buckets[key] = kept
		return false, 0
	}
	kept = append(kept, now)
	l.buckets[key] = kept
	return true, limit - len(kept)
}

