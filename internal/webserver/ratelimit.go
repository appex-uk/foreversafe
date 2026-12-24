package webserver

import (
	"net"
	"net/http"
	"sync"
	"time"
)

type rateBucket struct {
	Window time.Time
	Count  int
}

type rateLimiter struct {
	mu      sync.Mutex
	limit   int
	buckets map[string]rateBucket
}

func withRateLimit(limit int, next http.Handler) http.Handler {
	if limit <= 0 {
		return next
	}
	limiter := &rateLimiter{limit: limit, buckets: map[string]rateBucket{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			ip = host
		}
		now := time.Now()
		limiter.mu.Lock()
		bucket := limiter.buckets[ip]
		window := now.Truncate(time.Minute)
		if bucket.Window != window {
			bucket = rateBucket{Window: window}
		}
		bucket.Count++
		limiter.buckets[ip] = bucket
		allowed := bucket.Count <= limiter.limit
		limiter.mu.Unlock()
		if !allowed {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
