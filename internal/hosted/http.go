package hosted

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type HTTPServer struct {
	store *Store
}

func NewHTTPServer(store *Store) *HTTPServer { return &HTTPServer{store: store} }

func httpProblem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "about:blank", "title": http.StatusText(status),
		"status": status, "code": code, "detail": detail,
	})
}

func (s *HTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/live" || r.URL.Path == "/ready" {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/live" {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "UP"})
			return
		}
		readOnly, reason := s.store.RecoveryStatus()
		if readOnly {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "DOWN", "reason": reason})
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "UP"})
		return
	}
	const prefix = "/api/v1/vaults/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		httpProblem(w, http.StatusNotFound, "not_found", "hosted route not found")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, prefix)
	parts := strings.Split(rest, "/")
	if len(parts) < 3 || parts[1] != "objects" {
		httpProblem(w, http.StatusNotFound, "not_found", "hosted route not found")
		return
	}
	vaultID, objectID := parts[0], strings.Join(parts[2:], "/")
	account := r.Header.Get("X-Foreversafe-Account")
	if account == "" {
		httpProblem(w, http.StatusUnauthorized, "unauthenticated", "authentication is required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		object, err := s.store.GetObject(account, vaultID, objectID)
		if err != nil {
			s.writeError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.foreversafe.object")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("ETag", FormatVersionETag(object.Version))
		w.Header().Set("Foreversafe-Body-Sha256", hexSHA(object.BodySHA256[:]))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(object.Body)
	case http.MethodPut:
		limited := http.MaxBytesReader(w, r.Body, ObjectBodyLimit(objectID))
		defer limited.Close()
		body, err := ReadObjectBody(limited, objectID)
		if err != nil {
			if errors.Is(err, ErrTooLarge) {
				httpProblem(w, http.StatusRequestEntityTooLarge, "too_large", "object exceeds the configured size limit")
				return
			}
			httpProblem(w, http.StatusBadRequest, "invalid_object", "object body could not be read")
			return
		}
		idempotency := r.Header.Get("Idempotency-Key")
		if idempotency == "" {
			httpProblem(w, http.StatusBadRequest, "precondition_required", "Idempotency-Key is required")
			return
		}
		matchValues, noneValues := r.Header.Values("If-Match"), r.Header.Values("If-None-Match")
		if len(matchValues) > 1 || len(noneValues) > 1 {
			httpProblem(w, http.StatusBadRequest, "invalid_input", "conditional headers are invalid")
			return
		}
		var match, none *string
		if len(matchValues) == 1 {
			match = &matchValues[0]
		}
		if len(noneValues) == 1 {
			none = &noneValues[0]
		}
		expected, ifNone, err := ParseWritePreconditions(match, none)
		if errors.Is(err, ErrPreconditionRequired) {
			httpProblem(w, http.StatusPreconditionRequired, "precondition_required", "If-Match or If-None-Match is required")
			return
		}
		if err != nil {
			httpProblem(w, http.StatusBadRequest, "invalid_input", "conditional headers are invalid")
			return
		}
		result, err := s.store.PutObject(account, idempotency, vaultID, objectID, body, expected, ifNone)
		if err != nil {
			s.writeError(w, err)
			return
		}
		status := http.StatusOK
		if ifNone {
			status = http.StatusCreated
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", FormatVersionETag(result.Version))
		w.Header().Set("Foreversafe-Body-Sha256", hexSHA(result.BodySHA256[:]))
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"version": result.Version})
	default:
		httpProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "method is not allowed")
	}
}

func hexSHA(hash []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(hash)*2)
	for i, b := range hash {
		out[i*2], out[i*2+1] = digits[b>>4], digits[b&15]
	}
	return string(out)
}

func (s *HTTPServer) writeError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrRestoreReadOnly) {
		httpProblem(w, http.StatusServiceUnavailable, "restore_read_only", "service is read-only while restore audit replay completes")
		return
	}
	var pending *OwnerReplacementPendingError
	if errors.As(err, &pending) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"pendingSha256": pending.PendingSHA256,
			"pendingUntil":  pending.PendingUntil,
		})
		return
	}
	if errors.Is(err, ErrReplacementPending) {
		httpProblem(w, http.StatusConflict, "replacement_pending", "an owner replacement is already pending")
		return
	}
	if errors.Is(err, ErrOwnerReplacementUnavailable) {
		httpProblem(w, http.StatusServiceUnavailable, "owner_replacement_unavailable", "owner replacement is not yet available")
		return
	}
	if errors.Is(err, ErrUnauthorizedSigner) {
		httpProblem(w, http.StatusUnprocessableEntity, "unauthorised_signer", "the object signature is invalid or its signer is not authorised")
		return
	}
	if errors.Is(err, ErrBodyHashMismatch) {
		httpProblem(w, http.StatusUnprocessableEntity, "body_hash_mismatch", "the object body hash does not match")
		return
	}
	if errors.Is(err, ErrChainNotExtension) {
		httpProblem(w, http.StatusUnprocessableEntity, "chain_not_extension", "the audit chain does not extend the stored chain")
		return
	}
	if errors.Is(err, ErrStorage) {
		httpProblem(w, http.StatusServiceUnavailable, "service_unavailable", "storage is unavailable")
		return
	}
	if errors.Is(err, ErrVaultIDMismatch) {
		httpProblem(w, http.StatusUnprocessableEntity, "vault_id_mismatch", "object vault ID does not match the request")
		return
	}
	if errors.Is(err, ErrUnsupportedVersion) {
		httpProblem(w, http.StatusUnprocessableEntity, "unsupported_version", "object version is not supported")
		return
	}
	if errors.Is(err, ErrVersionConflict) {
		var conflict *VersionConflictError
		if !errors.As(err, &conflict) || conflict == nil {
			httpProblem(w, http.StatusServiceUnavailable, "service_unavailable", "storage is unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": "about:blank", "title": http.StatusText(http.StatusConflict),
			"status": http.StatusConflict, "code": "version_conflict",
			"detail": "the object version changed", "currentVersion": conflict.CurrentVersion,
		})
		return
	}
	switch err {
	case ErrNotFound:
		httpProblem(w, http.StatusNotFound, "not_found", "object not found")
	case ErrLimitReached:
		httpProblem(w, http.StatusConflict, "limit_reached", "the compartment item limit was reached")
	case ErrIdempotencyMismatch:
		httpProblem(w, http.StatusUnprocessableEntity, "idempotency_mismatch", "idempotency key has a different request")
	case ErrQuotaExceeded:
		httpProblem(w, http.StatusRequestEntityTooLarge, "quota_exceeded", "storage quota exceeded")
	case ErrTooLarge:
		httpProblem(w, http.StatusRequestEntityTooLarge, "too_large", "object exceeds the configured size limit")
	case ErrRetentionFloor:
		httpProblem(w, http.StatusConflict, "retention_floor", "pruning is below the retention floor")
	case ErrPreconditionRequired:
		httpProblem(w, http.StatusPreconditionRequired, "precondition_required", "If-Match or If-None-Match is required")
	default:
		httpProblem(w, http.StatusUnprocessableEntity, "invalid_object", err.Error())
	}
}
