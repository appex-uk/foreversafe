package vaultapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/appexuk/foreversafe/internal/hosted"
)

const maxCommitBytes = 32 << 20

type boundedBodyServer struct {
	ServerInterface
}

func (s boundedBodyServer) PutObjectV1(w http.ResponseWriter, r *http.Request, vaultID VaultId, objectID ObjectId, params PutObjectV1Params) {
	r.Body = http.MaxBytesReader(w, r.Body, hosted.ObjectBodyLimit(objectID))
	defer r.Body.Close()
	s.ServerInterface.PutObjectV1(w, r, vaultID, objectID, params)
}

func readBoundedJSONRequest(w http.ResponseWriter, r *http.Request, description string) bool {
	writeProblem := func(status int, code, detail string) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(problemDetail(status, code, detail, http.StatusText(status)))
	}
	if r.ContentLength > maxCommitBytes {
		writeProblem(http.StatusRequestEntityTooLarge, "too_large", "The "+description+" request exceeds the configured size limit.")
		return false
	}
	limited := http.MaxBytesReader(w, r.Body, maxCommitBytes)
	defer limited.Close()
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeProblem(http.StatusRequestEntityTooLarge, "too_large", "The "+description+" request exceeds the configured size limit.")
		} else {
			writeProblem(http.StatusBadRequest, "invalid_input", "The "+description+" request could not be read.")
		}
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}

func (s boundedBodyServer) CreateVaultV1(w http.ResponseWriter, r *http.Request, params CreateVaultV1Params) {
	if !readBoundedJSONRequest(w, r, "create-vault") {
		return
	}
	s.ServerInterface.CreateVaultV1(w, r, params)
}

func (s boundedBodyServer) CommitV1(w http.ResponseWriter, r *http.Request, vaultID VaultId, params CommitV1Params) {
	if !readBoundedJSONRequest(w, r, "commit") {
		return
	}
	s.ServerInterface.CommitV1(w, r, vaultID, params)
}

// InjectHandler connects the generated strict server to a net/http mux.
// Authentication middleware must set the account in context. The test-facing
// X-Foreversafe-Account header is a compatibility seam for conformance tests,
// not an authentication mechanism; production deployments must replace it.
func InjectHandler(mux *http.ServeMux, controller StrictServerInterface) {
	strict := NewStrictHandler(controller, nil)
	type lookupBucket struct {
		window time.Time
		count  int
	}
	var lookupMu sync.Mutex
	lookupBuckets := map[string]lookupBucket{}
	HandlerWithOptions(boundedBodyServer{ServerInterface: strict}, StdHTTPServerOptions{
		BaseRouter: mux,
		Middlewares: []MiddlewareFunc{func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if account := r.Header.Get("X-Foreversafe-Account"); account != "" {
					r = r.WithContext(WithAccount(r.Context(), account))
				}
				if !stepUpFrom(r.Context()) {
					r = r.WithContext(WithStepUp(r.Context(), r.Header.Get("X-Foreversafe-Step-Up") == "true"))
				}
				if r.Method == http.MethodPost && r.URL.Path == "/api/v1/account-lookups" {
					key := accountFrom(r.Context())
					if key == "" {
						key = r.RemoteAddr
						if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
							key = host
						}
					}
					now := time.Now()
					lookupMu.Lock()
					bucket := lookupBuckets[key]
					window := now.Truncate(time.Minute)
					if bucket.window != window {
						bucket = lookupBucket{window: window}
					}
					bucket.count++
					lookupBuckets[key] = bucket
					allowed := bucket.count <= 10
					lookupMu.Unlock()
					if !allowed {
						w.Header().Set("Content-Type", "application/problem+json")
						w.Header().Set("Retry-After", "60")
						w.WriteHeader(http.StatusTooManyRequests)
						_ = json.NewEncoder(w).Encode(problemDetail(http.StatusTooManyRequests, "rate_limited", "Too many account lookups.", http.StatusText(http.StatusTooManyRequests)))
						return
					}
				}
				next.ServeHTTP(w, r)
			})
		}},
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(problemDetail(http.StatusBadRequest, "invalid_input", err.Error(), http.StatusText(http.StatusBadRequest)))
		},
	})
}
