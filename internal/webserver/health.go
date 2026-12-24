package webserver

import (
	"encoding/json"
	"net/http"
)

func withHealthEndpoints(next http.Handler, ready func() (bool, string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/live" && r.URL.Path != "/ready" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/ready" && ready != nil {
			up, reason := ready()
			if !up {
				w.WriteHeader(http.StatusServiceUnavailable)
				if r.Method == http.MethodGet {
					_ = json.NewEncoder(w).Encode(map[string]string{"status": "DOWN", "reason": reason})
				}
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "UP"})
		}
	})
}
