package webserver

import (
	"fmt"
	"net/http"
	"sync"
	"time"
)

type genericMetrics struct {
	mu                sync.Mutex
	requests          uint64
	requestDurationNs uint64
	inFlight          int64
}

func (m *genericMetrics) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			m.mu.Lock()
			requests := m.requests
			durationSeconds := float64(m.requestDurationNs) / float64(time.Second)
			inFlight := m.inFlight
			m.mu.Unlock()
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = fmt.Fprintf(w, "# HELP foreversafe_http_requests_total Total HTTP requests.\n")
				_, _ = fmt.Fprintf(w, "# TYPE foreversafe_http_requests_total counter\n")
				_, _ = fmt.Fprintf(w, "foreversafe_http_requests_total %d\n", requests)
				_, _ = fmt.Fprintf(w, "# HELP foreversafe_http_request_duration_seconds Total HTTP request duration.\n")
				_, _ = fmt.Fprintf(w, "# TYPE foreversafe_http_request_duration_seconds counter\n")
				_, _ = fmt.Fprintf(w, "foreversafe_http_request_duration_seconds %f\n", durationSeconds)
				_, _ = fmt.Fprintf(w, "# HELP foreversafe_http_in_flight Current HTTP requests in flight.\n")
				_, _ = fmt.Fprintf(w, "# TYPE foreversafe_http_in_flight gauge\n")
				_, _ = fmt.Fprintf(w, "foreversafe_http_in_flight %d\n", inFlight)
			}
			return
		}
		start := time.Now()
		m.mu.Lock()
		m.inFlight++
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			m.requests++
			m.requestDurationNs += uint64(time.Since(start).Nanoseconds())
			m.inFlight--
			m.mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}
