package vaultapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	baseapi "github.com/appexuk/foreversafe/api/baseapi"
	"github.com/appexuk/foreversafe/internal/hosted"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

type accountContextKey struct{}
type stepUpContextKey struct{}

func WithAccount(ctx context.Context, accountID string) context.Context {
	return context.WithValue(ctx, accountContextKey{}, accountID)
}

func WithStepUp(ctx context.Context, stepUp bool) context.Context {
	return context.WithValue(ctx, stepUpContextKey{}, stepUp)
}

func stepUpFrom(ctx context.Context) bool {
	stepUp, _ := ctx.Value(stepUpContextKey{}).(bool)
	return stepUp
}

type Controller struct {
	store ObjectStore
}

type ObjectStore interface {
	LookupAccountContext(ctx context.Context, account, handle string) (id, displayName string, err error)
	GetObjectContext(ctx context.Context, account, vaultID, objectID string) (hosted.Object, error)
	PutObjectContext(ctx context.Context, account, idempotencyKey, vaultID, objectID string, body []byte, expected uint64, create bool) (hosted.WriteResult, error)
	CommitObjects(ctx context.Context, account, idempotencyKey, vaultID string, entries []hosted.CommitEntry) ([]hosted.WriteResult, error)
	SoftDeleteVault(ctx context.Context, vaultID, owner string) error
	RestoreVault(ctx context.Context, vaultID, owner string) error
	Prune(ctx context.Context, owner, vaultID, objectID string, beforeVersion, retentionFloor uint64) error
	CreateVaultAtomic(ctx context.Context, account, idempotencyKey, vaultID string, pending bool, entries []hosted.CommitEntry) ([]hosted.WriteResult, error)
	ListVaultsContext(ctx context.Context, account string) ([]hosted.VaultInfo, error)
	GetVaultContext(ctx context.Context, account, vaultID string) (hosted.VaultInfo, []hosted.ObjectInfo, error)
	ActivateVaultContext(ctx context.Context, vaultID, owner string) error
	ListObjectsContext(ctx context.Context, account, vaultID string) ([]hosted.ObjectInfo, error)
	DeleteObjectContext(ctx context.Context, account, vaultID, objectID string) error
	ListObjectVersionsContext(ctx context.Context, account, vaultID, objectID string, page, size int) ([]hosted.ObjectVersionInfo, int64, error)
	GetObjectVersionContext(ctx context.Context, account, vaultID, objectID string, version uint64) ([]byte, error)
	ListCollaboratorsContext(ctx context.Context, account, vaultID, compartmentID string, page, size int) ([]hosted.CollaboratorInfo, int64, error)
	AddCollaboratorContext(ctx context.Context, account, vaultID, compartmentID, collaboratorID string, stepUp bool) error
	RemoveCollaboratorContext(ctx context.Context, account, vaultID, compartmentID, collaboratorID string, stepUp bool) error
	ListCompartmentAuditContext(ctx context.Context, account, vaultID, compartmentID string, after int64) ([]hosted.AuditEntryInfo, int64, error)
	ListChangesContext(ctx context.Context, account, vaultID, compartmentID string, after int64, size int, epoch *int64) (hosted.ChangePage, error)
	CancelOwnerReplacementContext(ctx context.Context, account, vaultID string, pendingSHA256 string, signature []byte) error
}

func NewController(store ObjectStore) *Controller { return &Controller{store: store} }

func accountFrom(ctx context.Context) string {
	account, _ := ctx.Value(accountContextKey{}).(string)
	return account
}

func problemDetail(status int, code, detail, title string) baseapi.ProblemDetail {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		copy(id[:], []byte("foreversafe-probe"))
	}
	return baseapi.ProblemDetail{
		Type: "urn:foreversafe:problem:" + code, Title: title, Status: status,
		Code: code, Detail: &detail, TraceId: ptr(hex.EncodeToString(id[:])),
	}
}

func pagination(pageParam, sizeParam *int) (int, int, bool) {
	page, size := 0, 20
	if pageParam != nil {
		page = *pageParam
	}
	if sizeParam != nil {
		size = *sizeParam
	}
	return page, size, page >= 0 && size >= 1 && size <= 100
}

func pageBounds(page, size, total int) (int, int) {
	if page > total/size {
		return total, total
	}
	start := min(page*size, total)
	return start, start + min(size, total-start)
}

func versionConflictProblem(err error, detail string) (VersionConflictApplicationProblemPlusJSONResponse, bool) {
	var conflict *hosted.VersionConflictError
	if !errors.As(err, &conflict) || conflict == nil || conflict.CurrentVersion > uint64(^uint(0)>>1) {
		return VersionConflictApplicationProblemPlusJSONResponse{}, false
	}
	current := int(conflict.CurrentVersion)
	return VersionConflictApplicationProblemPlusJSONResponse{
		Code: "version_conflict", Detail: ptr(detail), CurrentVersion: &current,
		Status: 409, Title: "Conflict", Type: "urn:foreversafe:problem:version_conflict",
	}, true
}

func stalePolicyProblem(err error) (VersionConflictApplicationProblemPlusJSONResponse, bool) {
	var stale *hosted.StalePolicyError
	if !errors.As(err, &stale) || stale == nil || stale.CurrentGeneration == 0 || uint64(stale.CurrentGeneration) > uint64(^uint(0)>>1) {
		return VersionConflictApplicationProblemPlusJSONResponse{}, false
	}
	generation := int(stale.CurrentGeneration)
	return VersionConflictApplicationProblemPlusJSONResponse{
		Code: "stale_policy", Detail: ptr("The compartment policy generation changed."), CurrentGeneration: &generation,
		Status: 409, Title: "Conflict", Type: "urn:foreversafe:problem:stale_policy",
	}, true
}

func epochChangedProblem(err error) (VersionConflictApplicationProblemPlusJSONResponse, bool) {
	var changed *hosted.EpochChangedError
	if !errors.As(err, &changed) || changed == nil || changed.CurrentEpoch < 0 || uint64(changed.CurrentEpoch) > uint64(^uint(0)>>1) {
		return VersionConflictApplicationProblemPlusJSONResponse{}, false
	}
	current := changed.CurrentEpoch
	return VersionConflictApplicationProblemPlusJSONResponse{
		Code: "epoch_changed", Detail: ptr("The service restore epoch changed."),
		CurrentEpoch: &current, Status: 409, Title: "Conflict",
		Type: "urn:foreversafe:problem:epoch_changed",
	}, true
}

func getObjectProblem(err error) GetObjectV1ResponseObject {
	switch {
	case errors.Is(err, hosted.ErrNotFound):
		body := problemDetail(404, "not_found", "The object was not found.", "Not Found")
		return GetObjectV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrForbidden):
		body := problemDetail(404, "not_found", "The object was not found.", "Not Found")
		return GetObjectV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrUnauthorized):
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return GetObjectV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}
	case errors.Is(err, hosted.ErrStorage):
		body := problemDetail(503, "service_unavailable", "Storage is temporarily unavailable.", "Service Unavailable")
		return GetObjectV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}
	default:
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return GetObjectV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}
	}
}

func putObjectProblem(err error) PutObjectV1ResponseObject {
	var pending *hosted.OwnerReplacementPendingError
	if errors.As(err, &pending) {
		return PutObjectV1202JSONResponse(PendingResult{
			PendingSha256: Sha256Hex(pending.PendingSHA256),
			PendingUntil:  pending.PendingUntil,
		})
	}
	switch {
	case errors.Is(err, hosted.ErrReplacementPending):
		return PutObjectV1409ApplicationProblemPlusJSONResponse{
			VersionConflictApplicationProblemPlusJSONResponse: VersionConflictApplicationProblemPlusJSONResponse{
				Code: "replacement_pending", Detail: ptr("An owner replacement is already pending."),
				Status: 409, Title: "Conflict", Type: "urn:foreversafe:problem:replacement_pending",
			},
		}
	case errors.Is(err, hosted.ErrNotFound):
		body := problemDetail(404, "not_found", "The object was not found.", "Not Found")
		return PutObjectV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrForbidden):
		body := problemDetail(403, "forbidden", "The account lacks permission for the object.", "Forbidden")
		return PutObjectV1403ApplicationProblemPlusJSONResponse{
			ForbiddenApplicationProblemPlusJSONResponse: baseapi.ForbiddenApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrUnauthorized):
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return PutObjectV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}
	case errors.Is(err, hosted.ErrVersionConflict):
		body, ok := versionConflictProblem(err, "The object version changed.")
		if !ok {
			return putObjectProblem(hosted.ErrStorage)
		}
		return PutObjectV1409ApplicationProblemPlusJSONResponse{
			VersionConflictApplicationProblemPlusJSONResponse: body,
		}
	case errors.Is(err, hosted.ErrStalePolicy):
		body, ok := stalePolicyProblem(err)
		if !ok {
			return putObjectProblem(hosted.ErrStorage)
		}
		return PutObjectV1409ApplicationProblemPlusJSONResponse{VersionConflictApplicationProblemPlusJSONResponse: body}
	case errors.Is(err, hosted.ErrRestoreFence):
		body := problemDetail(423, "restore_fence", "The compartment requires restore repair.", "Locked")
		return PutObjectV1423ApplicationProblemPlusJSONResponse{
			LockedApplicationProblemPlusJSONResponse: LockedApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrRotationOverdue):
		body := problemDetail(423, "rotation_overdue", "The compartment owner must complete the overdue rotation.", "Locked")
		return PutObjectV1423ApplicationProblemPlusJSONResponse{
			LockedApplicationProblemPlusJSONResponse: LockedApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrUseCommit):
		body := problemDetail(422, "use_commit", "Generation-raising header updates must use a commit.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrResealIncomplete):
		body := problemDetail(422, "invalid_transition", "The compartment has items still awaiting resealing.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrInvalidTransition):
		body := problemDetail(422, "invalid_transition", "The compartment policy transition is invalid.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrQuotaExceeded):
		body := problemDetail(413, "quota_exceeded", "The storage quota was exceeded.", "Payload Too Large")
		return PutObjectV1413ApplicationProblemPlusJSONResponse{
			PayloadTooLargeApplicationProblemPlusJSONResponse: baseapi.PayloadTooLargeApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrTooLarge):
		body := problemDetail(413, "too_large", "The object exceeds the configured size limit.", "Payload Too Large")
		return PutObjectV1413ApplicationProblemPlusJSONResponse{
			PayloadTooLargeApplicationProblemPlusJSONResponse: baseapi.PayloadTooLargeApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrChainTooLong):
		body := problemDetail(422, "chain_too_long", "The compartment policy chain exceeds the configured limit.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrLimitReached):
		body := VersionConflictApplicationProblemPlusJSONResponse{
			Code: "limit_reached", Detail: ptr("The compartment item limit was reached."),
			Status: 409, Title: "Conflict", Type: "urn:foreversafe:problem:limit_reached",
		}
		return PutObjectV1409ApplicationProblemPlusJSONResponse{
			VersionConflictApplicationProblemPlusJSONResponse: body,
		}
	case errors.Is(err, hosted.ErrIdempotencyMismatch):
		body := problemDetail(422, "idempotency_mismatch", "The idempotency key has a different request.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrUnauthorizedSigner):
		body := problemDetail(422, "unauthorised_signer", "The object signature is invalid or its signer is not authorised.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrSlotMismatch):
		body := problemDetail(422, "slot_set_mismatch", "The compartment slots do not match its signed policy chain.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrChainNotExtension):
		body := problemDetail(422, "chain_not_extension", "The audit chain does not extend the stored chain.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrOwnerReplacementUnavailable):
		body := problemDetail(503, "owner_replacement_unavailable", "Owner replacement is not yet available.", "Service Unavailable")
		return PutObjectV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}
	case errors.Is(err, hosted.ErrBodyHashMismatch):
		body := problemDetail(422, "body_hash_mismatch", "The object body hash does not match the submitted nonce and ciphertext.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrPreconditionRequired):
		body := problemDetail(428, "precondition_required", "If-Match or If-None-Match is required.", "Precondition Required")
		return PutObjectV1428ApplicationProblemPlusJSONResponse{
			PreconditionRequiredApplicationProblemPlusJSONResponse: baseapi.PreconditionRequiredApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrVaultIDMismatch):
		body := problemDetail(422, "vault_id_mismatch", "The object vault ID does not match the request.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrUnsupportedVersion):
		body := problemDetail(422, "unsupported_version", "The object version is not supported.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrRestoreReadOnly):
		body := problemDetail(503, "restore_read_only", "The service is read-only while restore audit replay completes.", "Service Unavailable")
		return PutObjectV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}
	case errors.Is(err, hosted.ErrInvalidObject):
		body := problemDetail(422, "invalid_object", "The object body is invalid.", "Unprocessable Entity")
		return PutObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}
	case errors.Is(err, hosted.ErrStorage):
		body := problemDetail(503, "service_unavailable", "Storage is temporarily unavailable.", "Service Unavailable")
		return PutObjectV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}
	default:
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return PutObjectV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}
	}
}

func ptr(value string) *string { return &value }

func (c *Controller) GetObjectV1(ctx context.Context, request GetObjectV1RequestObject) (GetObjectV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return GetObjectV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	object, err := c.store.GetObjectContext(ctx, account, request.VaultId, request.ObjectId)
	if err != nil {
		return getObjectProblem(err), nil
	}
	etag := hosted.FormatVersionETag(object.Version)
	bodyHash := hex.EncodeToString(object.BodySHA256[:])
	var rotationPending *string
	if object.RotationPending {
		value := "true"
		rotationPending = &value
	}
	return GetObjectV1200ApplicationvndForeversafeObjectResponse{
		Body: bytes.NewReader(object.Body),
		Headers: GetObjectV1200ResponseHeaders{
			ETag: &etag, ForeversafeBodySha256: &bodyHash,
			ForeversafeRotationPending: rotationPending,
		},
		ContentLength: int64(len(object.Body)),
	}, nil
}

func (c *Controller) PutObjectV1(ctx context.Context, request PutObjectV1RequestObject) (PutObjectV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return PutObjectV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	var ifNoneMatch *string
	if request.Params.IfNoneMatch != nil {
		value := string(*request.Params.IfNoneMatch)
		ifNoneMatch = &value
	}
	expected, create, err := hosted.ParseWritePreconditions(request.Params.IfMatch, ifNoneMatch)
	if errors.Is(err, hosted.ErrPreconditionRequired) {
		body := problemDetail(428, "precondition_required", "If-Match or If-None-Match is required.", "Precondition Required")
		return PutObjectV1428ApplicationProblemPlusJSONResponse{
			PreconditionRequiredApplicationProblemPlusJSONResponse: baseapi.PreconditionRequiredApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	if err != nil {
		body := problemDetail(400, "invalid_input", "Conditional headers are invalid.", "Bad Request")
		return PutObjectV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	body, err := hosted.ReadObjectBody(request.Body, request.ObjectId)
	if err != nil {
		if errors.Is(err, hosted.ErrTooLarge) {
			return putObjectProblem(err), nil
		}
		body := problemDetail(400, "invalid_input", "The object body could not be read.", "Bad Request")
		return PutObjectV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	result, err := c.store.PutObjectContext(ctx, account, string(request.Params.IdempotencyKey), request.VaultId, request.ObjectId, body, expected, create)
	if err != nil {
		return putObjectProblem(err), nil
	}
	etag := hosted.FormatVersionETag(result.Version)
	write := WriteResult{
		BodySha256: Sha256Hex(hex.EncodeToString(result.BodySHA256[:])),
		ChangeSeq:  result.ChangeSeq, ObjectId: request.ObjectId, Size: len(body), Version: int(result.Version),
	}
	if create {
		return PutObjectV1201JSONResponse{Body: write, Headers: PutObjectV1201ResponseHeaders{ETag: &etag}}, nil
	}
	var rotationPending *string
	if result.RotationPending {
		value := "true"
		rotationPending = &value
	}
	return PutObjectV1200JSONResponse{Body: write, Headers: PutObjectV1200ResponseHeaders{
		ETag: &etag, ForeversafeRotationPending: rotationPending,
	}}, nil
}

// The remaining operations are implemented by dedicated hosted tasks. These
// methods keep the generated strict interface complete and return not implemented
// until their owning task adds behavior.
func (c *Controller) LookupAccountV1(ctx context.Context, request LookupAccountV1RequestObject) (LookupAccountV1ResponseObject, error) {
	if accountFrom(ctx) == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return LookupAccountV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if request.Body == nil || len(request.Body.Handle) < 3 || len(request.Body.Handle) > 254 {
		body := problemDetail(400, "invalid_input", "The account lookup request is invalid.", "Bad Request")
		return LookupAccountV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	id, displayName, err := c.store.LookupAccountContext(ctx, accountFrom(ctx), request.Body.Handle)
	if err != nil {
		if errors.Is(err, hosted.ErrNotFound) {
			body := problemDetail(404, "not_found", "No active account matches the handle.", "Not Found")
			return LookupAccountV1404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
			}, nil
		}
		body := problemDetail(503, "service_unavailable", "The account directory is unavailable.", "Service Unavailable")
		return LookupAccountV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 {
		body := problemDetail(503, "service_unavailable", "The account directory is unavailable.", "Service Unavailable")
		return LookupAccountV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	var accountID openapi_types.UUID
	copy(accountID[:], raw)
	return LookupAccountV1200JSONResponse(AccountLookupResult{AccountId: accountID, DisplayName: displayName}), nil
}
func (c *Controller) GetLimitsV1(ctx context.Context, _ GetLimitsV1RequestObject) (GetLimitsV1ResponseObject, error) {
	if accountFrom(ctx) == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return GetLimitsV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	limits := Limits{
		ApiVersion: "v1", IdempotencyWindowSeconds: 604800, MaxChangesPageSize: 1000,
		MaxCommitBytes: maxCommitBytes, MaxCommitEntries: 64, MaxCompartmentsPerVault: 64,
		MaxHeaderBodyBytes: hosted.MaxHeaderBodyBytes, MaxHeaderChainEvents: 256, MaxItemBodyBytes: hosted.MaxItemBodyBytes,
		MaxItemCiphertextBytes: 2 << 20, MaxItemsPerCompartment: 10000, MaxRootBodyBytes: hosted.MaxRootBodyBytes,
		MaxSlotsPerCompartment: 64, MaxVaultsPerAccount: 20, PendingVaultExpiryHours: 72,
		PruneRetentionFloorDays: 30, RotationGraceSeconds: 7 * 24 * 60 * 60,
		SoftDeleteRetentionDays: 30, StorageQuotaBytes: 5 << 30,
		SupportedFormatVersions: []string{"3"},
	}
	return GetLimitsV1200JSONResponse(limits), nil
}
func (c *Controller) ListVaultsV1(ctx context.Context, request ListVaultsV1RequestObject) (ListVaultsV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return ListVaultsV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	page, size, valid := pagination(request.Params.Page, request.Params.Size)
	if !valid {
		body := problemDetail(400, "invalid_input", "The pagination parameters are invalid.", "Bad Request")
		return ListVaultsV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	infos, err := c.store.ListVaultsContext(ctx, account)
	if err != nil {
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return ListVaultsV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	includePending := request.Params.IncludePending != nil && *request.Params.IncludePending
	content := make([]VaultSummary, 0)
	for _, info := range infos {
		if info.Pending && !includePending {
			continue
		}
		state := VaultState(info.State)
		content = append(content, VaultSummary{VaultId: info.VaultID, Role: VaultSummaryRoleOwner, State: state})
	}
	start, end := pageBounds(page, size, len(content))
	return ListVaultsV1200JSONResponse(VaultPage{Content: content[start:end], Page: page, Size: size, TotalElements: int64(len(content))}), nil
}
func (c *Controller) CreateVaultV1(ctx context.Context, request CreateVaultV1RequestObject) (CreateVaultV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return CreateVaultV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if request.Body == nil {
		body := problemDetail(400, "invalid_input", "The create-vault request is invalid.", "Bad Request")
		return CreateVaultV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	if len(request.Body.Entries) == 0 || len(request.Body.Entries) > 64 ||
		request.Body.Entries[0].ObjectId != "root" || request.Body.Entries[0].Operation != CommitEntryOperationPut ||
		request.Body.Entries[0].ExpectedVersion != 0 || request.Body.Entries[0].Body == nil {
		body := problemDetail(400, "invalid_input", "The create-vault entry is invalid.", "Bad Request")
		return CreateVaultV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	pending := request.Body.Pending != nil && *request.Body.Pending
	entries := make([]hosted.CommitEntry, 0, len(request.Body.Entries))
	seen := map[string]bool{}
	for _, entry := range request.Body.Entries {
		if entry.Operation != CommitEntryOperationPut || entry.ExpectedVersion != 0 ||
			entry.Body == nil || entry.ExpectedChangeSeq != nil || entry.ExpectedEpoch != nil ||
			entry.ReviewedAuditSeq != nil || seen[entry.ObjectId] {
			body := problemDetail(400, "invalid_input", "The create-vault entry is invalid.", "Bad Request")
			return CreateVaultV1400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
			}, nil
		}
		if entry.ObjectId != "root" && len(entry.ObjectId) > len("compartment.") &&
			entry.ObjectId[:len("compartment.")] != "compartment." {
			body := problemDetail(400, "invalid_input", "The create-vault entry is invalid.", "Bad Request")
			return CreateVaultV1400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
			}, nil
		}
		seen[entry.ObjectId] = true
		entries = append(entries, hosted.CommitEntry{
			ObjectID: entry.ObjectId, Body: *entry.Body, Operation: hosted.CommitPut, ExpectedVersion: 0,
		})
	}
	results, err := c.store.CreateVaultAtomic(ctx, account, string(request.Params.IdempotencyKey), request.Body.VaultId, pending,
		entries)
	if err != nil {
		switch {
		case errors.Is(err, hosted.ErrVersionConflict):
			return CreateVaultV1409ApplicationProblemPlusJSONResponse{
				VersionConflictApplicationProblemPlusJSONResponse: VersionConflictApplicationProblemPlusJSONResponse{
					Code: "version_conflict", Detail: ptr("The vault already exists."),
					Status: 409, Title: "Conflict", Type: "urn:foreversafe:problem:version_conflict",
				},
			}, nil
		case errors.Is(err, hosted.ErrIdempotencyMismatch), errors.Is(err, hosted.ErrInvalidObject),
			errors.Is(err, hosted.ErrUnauthorizedSigner), errors.Is(err, hosted.ErrBodyHashMismatch):
			code := "invalid_object"
			switch {
			case errors.Is(err, hosted.ErrIdempotencyMismatch):
				code = "idempotency_mismatch"
			case errors.Is(err, hosted.ErrVaultIDMismatch):
				code = "vault_id_mismatch"
			case errors.Is(err, hosted.ErrUnsupportedVersion):
				code = "unsupported_version"
			case errors.Is(err, hosted.ErrUnauthorizedSigner):
				code = "unauthorised_signer"
			case errors.Is(err, hosted.ErrBodyHashMismatch):
				code = "body_hash_mismatch"
			}
			body := problemDetail(422, code, "The create-vault request could not be applied.", "Unprocessable Entity")
			return CreateVaultV1422ApplicationProblemPlusJSONResponse{
				UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrQuotaExceeded), errors.Is(err, hosted.ErrTooLarge):
			code := "too_large"
			if errors.Is(err, hosted.ErrQuotaExceeded) {
				code = "quota_exceeded"
			}
			body := problemDetail(413, code, "The create-vault request exceeds a storage limit.", "Payload Too Large")
			return CreateVaultV1413ApplicationProblemPlusJSONResponse{
				PayloadTooLargeApplicationProblemPlusJSONResponse: baseapi.PayloadTooLargeApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrUnauthorized):
			body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
			return CreateVaultV1401ApplicationProblemPlusJSONResponse{
				UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
			}, nil
		}
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return CreateVaultV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if len(results) != len(entries) {
		return nil, errors.New("hosted: vault creation returned an invalid result count")
	}
	writes := make([]WriteResult, len(results))
	for i, result := range results {
		writes[i] = WriteResult{
			BodySha256: Sha256Hex(hex.EncodeToString(result.BodySHA256[:])),
			ChangeSeq:  result.ChangeSeq, ObjectId: entries[i].ObjectID,
			Size: len(entries[i].Body), Version: int(result.Version),
		}
	}
	return CreateVaultV1201JSONResponse(CommitResult{Entries: writes}), nil
}
func (c *Controller) DeleteVaultV1(ctx context.Context, request DeleteVaultV1RequestObject) (DeleteVaultV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return DeleteVaultV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if err := c.store.SoftDeleteVault(ctx, request.VaultId, account); err != nil {
		body := problemDetail(404, "not_found", "The vault was not found.", "Not Found")
		return DeleteVaultV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	return DeleteVaultV1204Response{}, nil
}
func (c *Controller) GetVaultV1(ctx context.Context, request GetVaultV1RequestObject) (GetVaultV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return GetVaultV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	info, objects, err := c.store.GetVaultContext(ctx, account, request.VaultId)
	if err != nil {
		body := problemDetail(404, "not_found", "The vault was not found.", "Not Found")
		return GetVaultV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	summaries := make([]ObjectSummary, 0, len(objects))
	for _, object := range objects {
		var pendingSince *time.Time
		if object.RotationPending && !object.RotationPendingSince.IsZero() {
			value := object.RotationPendingSince
			pendingSince = &value
		}
		summaries = append(summaries, ObjectSummary{
			BodySha256: Sha256Hex(hex.EncodeToString(object.BodySHA256[:])),
			ObjectId:   object.ObjectID, RotationPending: object.RotationPending,
			RotationPendingSince: pendingSince,
			Size:                 object.Size, State: ObjectSummaryStateActive,
			UpdatedAt: object.UpdatedAt, Version: object.Version,
		})
	}
	created := info.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	detail := VaultDetail{
		VaultId: info.VaultID, State: VaultState(info.State),
		CreatedAt: created, Objects: summaries, StorageBytes: info.StorageBytes,
	}
	if !info.DeletedAt.IsZero() {
		detail.DeletedAt = &info.DeletedAt
	}
	return GetVaultV1200JSONResponse(detail), nil
}
func (c *Controller) ActivateVaultV1(ctx context.Context, request ActivateVaultV1RequestObject) (ActivateVaultV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return ActivateVaultV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if err := c.store.ActivateVaultContext(ctx, request.VaultId, account); err != nil {
		body := problemDetail(404, "not_found", "The pending vault was not found.", "Not Found")
		return ActivateVaultV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	return ActivateVaultV1204Response{}, nil
}
func (c *Controller) CommitV1(ctx context.Context, request CommitV1RequestObject) (CommitV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return CommitV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if request.Body == nil {
		body := problemDetail(400, "invalid_input", "The commit request is invalid.", "Bad Request")
		return CommitV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	if len(request.Body.Entries) == 0 || len(request.Body.Entries) > 64 {
		body := problemDetail(400, "invalid_input", "The commit entry is invalid.", "Bad Request")
		return CommitV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	entries := make([]hosted.CommitEntry, 0, len(request.Body.Entries))
	for _, entry := range request.Body.Entries {
		if entry.Operation == CommitEntryOperationDelete {
			if entry.Body != nil || entry.ExpectedVersion < 0 {
				body := problemDetail(400, "invalid_input", "The commit entry is invalid.", "Bad Request")
				return CommitV1400ApplicationProblemPlusJSONResponse{
					BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
				}, nil
			}
			entries = append(entries, hosted.CommitEntry{ObjectID: entry.ObjectId, Operation: hosted.CommitDelete, ExpectedVersion: uint64(entry.ExpectedVersion)})
			continue
		}
		if entry.Operation != CommitEntryOperationPut || entry.Body == nil || entry.ExpectedVersion < 0 {
			body := problemDetail(400, "invalid_input", "The commit entry is invalid.", "Bad Request")
			return CommitV1400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
			}, nil
		}
		var changeSeq *uint64
		if entry.ExpectedChangeSeq != nil {
			if *entry.ExpectedChangeSeq < 0 {
				return CommitV1400ApplicationProblemPlusJSONResponse{
					BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(problemDetail(400, "invalid_input", "The commit entry is invalid.", "Bad Request")),
				}, nil
			}
			value := uint64(*entry.ExpectedChangeSeq)
			changeSeq = &value
		}
		var reviewed *uint64
		if entry.ReviewedAuditSeq != nil {
			if *entry.ReviewedAuditSeq < 0 {
				return CommitV1400ApplicationProblemPlusJSONResponse{
					BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(problemDetail(400, "invalid_input", "The commit entry is invalid.", "Bad Request")),
				}, nil
			}
			value := uint64(*entry.ReviewedAuditSeq)
			reviewed = &value
		}
		entries = append(entries, hosted.CommitEntry{
			ObjectID: entry.ObjectId, Body: *entry.Body, Operation: hosted.CommitPut,
			ExpectedVersion: uint64(entry.ExpectedVersion), ExpectedChangeSeq: changeSeq,
			ExpectedEpoch: entry.ExpectedEpoch, ReviewedAuditSeq: reviewed,
		})
	}
	results, err := c.store.CommitObjects(ctx, account, string(request.Params.IdempotencyKey), request.VaultId, entries)
	if err != nil {
		var pending *hosted.OwnerReplacementPendingError
		if errors.As(err, &pending) {
			return CommitV1202JSONResponse(PendingResult{
				PendingSha256: Sha256Hex(pending.PendingSHA256),
				PendingUntil:  pending.PendingUntil,
			}), nil
		}
		switch {
		case errors.Is(err, hosted.ErrTooManyResealEntries):
			body := problemDetail(400, "invalid_input", "A reseal batch exceeds 63 entries.", "Bad Request")
			return CommitV1400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrPreconditionMissing):
			body := problemDetail(422, "precondition_missing", "The rotation commit is missing both preconditions.", "Unprocessable Entity")
			return CommitV1422ApplicationProblemPlusJSONResponse{
				UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrResealIncomplete):
			body := problemDetail(422, "invalid_transition", "The compartment has items still awaiting resealing.", "Unprocessable Entity")
			return CommitV1422ApplicationProblemPlusJSONResponse{
				UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrInvalidTransition):
			body := problemDetail(422, "invalid_transition", "The compartment policy transition is invalid.", "Unprocessable Entity")
			return CommitV1422ApplicationProblemPlusJSONResponse{
				UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrReplacementPending):
			return CommitV1409ApplicationProblemPlusJSONResponse{
				VersionConflictApplicationProblemPlusJSONResponse: VersionConflictApplicationProblemPlusJSONResponse{
					Code: "replacement_pending", Detail: ptr("An owner replacement is already pending."),
					Status: 409, Title: "Conflict", Type: "urn:foreversafe:problem:replacement_pending",
				},
			}, nil
		case errors.Is(err, hosted.ErrEpochChanged):
			body, ok := epochChangedProblem(err)
			if ok {
				return CommitV1409ApplicationProblemPlusJSONResponse{VersionConflictApplicationProblemPlusJSONResponse: body}, nil
			}
		case errors.Is(err, hosted.ErrVersionConflict):
			body, ok := versionConflictProblem(err, "The commit could not be applied.")
			if !ok {
				break
			}
			return CommitV1409ApplicationProblemPlusJSONResponse{
				VersionConflictApplicationProblemPlusJSONResponse: body,
			}, nil
		case errors.Is(err, hosted.ErrStalePolicy):
			body, ok := stalePolicyProblem(err)
			if ok {
				return CommitV1409ApplicationProblemPlusJSONResponse{VersionConflictApplicationProblemPlusJSONResponse: body}, nil
			}
		case errors.Is(err, hosted.ErrRestoreFence):
			body := problemDetail(423, "restore_fence", "The compartment requires restore repair.", "Locked")
			return CommitV1423ApplicationProblemPlusJSONResponse{
				LockedApplicationProblemPlusJSONResponse: LockedApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrRotationOverdue):
			body := problemDetail(423, "rotation_overdue", "The compartment owner must complete the overdue rotation.", "Locked")
			return CommitV1423ApplicationProblemPlusJSONResponse{
				LockedApplicationProblemPlusJSONResponse: LockedApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrLimitReached):
			body := VersionConflictApplicationProblemPlusJSONResponse{
				Code: "limit_reached", Detail: ptr("The commit could not be applied."),
				Status: 409, Title: "Conflict", Type: "urn:foreversafe:problem:limit_reached",
			}
			return CommitV1409ApplicationProblemPlusJSONResponse{
				VersionConflictApplicationProblemPlusJSONResponse: body,
			}, nil
		case errors.Is(err, hosted.ErrNotFound), errors.Is(err, hosted.ErrForbidden):
			body := problemDetail(404, "not_found", "The vault or object was not found.", "Not Found")
			return CommitV1404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrUnauthorized):
			body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
			return CommitV1401ApplicationProblemPlusJSONResponse{
				UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
			}, nil
		case errors.Is(err, hosted.ErrQuotaExceeded), errors.Is(err, hosted.ErrTooLarge):
			code := "too_large"
			if errors.Is(err, hosted.ErrQuotaExceeded) {
				code = "quota_exceeded"
			}
			body := problemDetail(413, code, "The commit exceeds a storage limit.", "Payload Too Large")
			return CommitV1413ApplicationProblemPlusJSONResponse{
				PayloadTooLargeApplicationProblemPlusJSONResponse: baseapi.PayloadTooLargeApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrOwnerReplacementUnavailable):
			body := problemDetail(503, "owner_replacement_unavailable", "Owner replacement is not yet available.", "Service Unavailable")
			return CommitV1503ApplicationProblemPlusJSONResponse{
				ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
			}, nil
		case errors.Is(err, hosted.ErrIdempotencyMismatch), errors.Is(err, hosted.ErrInvalidObject),
			errors.Is(err, hosted.ErrChainNotExtension), errors.Is(err, hosted.ErrBodyHashMismatch),
			errors.Is(err, hosted.ErrUnauthorizedSigner):
			code := "invalid_object"
			switch {
			case errors.Is(err, hosted.ErrIdempotencyMismatch):
				code = "idempotency_mismatch"
			case errors.Is(err, hosted.ErrVaultIDMismatch):
				code = "vault_id_mismatch"
			case errors.Is(err, hosted.ErrUnsupportedVersion):
				code = "unsupported_version"
			case errors.Is(err, hosted.ErrChainNotExtension):
				code = "chain_not_extension"
			case errors.Is(err, hosted.ErrBodyHashMismatch):
				code = "body_hash_mismatch"
			case errors.Is(err, hosted.ErrUnauthorizedSigner):
				code = "unauthorised_signer"
			}
			body := problemDetail(422, code, "The commit request could not be applied.", "Unprocessable Entity")
			return CommitV1422ApplicationProblemPlusJSONResponse{
				UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
			}, nil
		}
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return CommitV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if len(results) != len(entries) {
		return nil, errors.New("hosted: commit returned an invalid result count")
	}
	writes := make([]WriteResult, len(results))
	for i, result := range results {
		writes[i] = WriteResult{
			BodySha256: Sha256Hex(hex.EncodeToString(result.BodySHA256[:])),
			ChangeSeq:  result.ChangeSeq, ObjectId: entries[i].ObjectID, Size: len(entries[i].Body), Version: int(result.Version),
		}
	}
	return CommitV1200JSONResponse(CommitResult{Entries: writes}), nil
}
func (c *Controller) ListCompartmentAuditV1(ctx context.Context, request ListCompartmentAuditV1RequestObject) (ListCompartmentAuditV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return ListCompartmentAuditV1401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body}}, nil
	}
	after := int64(0)
	if request.Params.After != nil {
		after = *request.Params.After
	}
	if after < 0 {
		body := problemDetail(400, "invalid_input", "The audit cursor is invalid.", "Bad Request")
		return ListCompartmentAuditV1400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body)}, nil
	}
	entries, next, err := c.store.ListCompartmentAuditContext(ctx, account, request.VaultId, request.CompartmentId, after)
	if err != nil {
		if errors.Is(err, hosted.ErrForbidden) {
			body := problemDetail(403, "forbidden", "The account is not the vault owner.", "Forbidden")
			return ListCompartmentAuditV1403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: baseapi.ForbiddenApplicationProblemPlusJSONResponse(body)}, nil
		}
		if errors.Is(err, hosted.ErrNotFound) {
			body := problemDetail(404, "not_found", "The compartment was not found.", "Not Found")
			return ListCompartmentAuditV1404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body)}, nil
		}
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return ListCompartmentAuditV1503ApplicationProblemPlusJSONResponse{ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body}}, nil
	}
	content := make([]AuditEntry, 0, len(entries))
	for _, entry := range entries {
		item := AuditEntry{AuditSeq: entry.AuditSeq, At: entry.At, Type: AuditEntryType(entry.Type)}
		if entry.PolicyGeneration != nil {
			value := int(*entry.PolicyGeneration)
			item.PolicyGeneration = &value
		}
		if entry.HeaderSHA256 != nil {
			value := Sha256Hex(hex.EncodeToString(entry.HeaderSHA256[:]))
			item.HeaderSha256 = &value
		}
		if entry.AccountID != nil {
			raw, decodeErr := hex.DecodeString(*entry.AccountID)
			if decodeErr == nil && len(raw) == 16 {
				var id openapi_types.UUID
				copy(id[:], raw)
				item.AccountId = &id
			}
		}
		if entry.DisplayName != nil {
			value := *entry.DisplayName
			item.DisplayName = &value
		}
		if entry.RestoreEpoch != nil {
			value := *entry.RestoreEpoch
			item.RestoreEpoch = &value
		}
		content = append(content, item)
	}
	return ListCompartmentAuditV1200JSONResponse(AuditPage{Content: content, NextCursor: next, HasMore: false}), nil
}
func (c *Controller) ListCompartmentChangesV1(ctx context.Context, request ListCompartmentChangesV1RequestObject) (ListCompartmentChangesV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return ListCompartmentChangesV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	after := int64(0)
	if request.Params.After != nil {
		after = *request.Params.After
	}
	size := 100
	if request.Params.Limit != nil {
		size = *request.Params.Limit
	}
	var epoch *int64
	if request.Params.Epoch != nil {
		value := int64(*request.Params.Epoch)
		epoch = &value
	}
	page, err := c.store.ListChangesContext(ctx, account, request.VaultId, request.CompartmentId, after, size, epoch)
	if err != nil {
		switch {
		case errors.Is(err, hosted.ErrInvalidObject):
			body := problemDetail(400, "invalid_input", "The change cursor or limit is invalid.", "Bad Request")
			return ListCompartmentChangesV1400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrEpochChanged):
			var changed *hosted.EpochChangedError
			if errors.As(err, &changed) {
				return ListCompartmentChangesV1409ApplicationProblemPlusJSONResponse{
					Code:         "epoch_changed",
					CurrentEpoch: &changed.CurrentEpoch,
					Detail:       ptr("The service restore epoch changed."),
					Status:       409,
					Title:        "Conflict",
					Type:         "urn:foreversafe:problem:epoch_changed",
				}, nil
			}
		case errors.Is(err, hosted.ErrNotFound):
			body := problemDetail(404, "not_found", "The compartment was not found.", "Not Found")
			return ListCompartmentChangesV1404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrUnauthorized):
			body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
			return ListCompartmentChangesV1401ApplicationProblemPlusJSONResponse{
				UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
			}, nil
		case errors.Is(err, hosted.ErrStorage):
			body := problemDetail(503, "service_unavailable", "The change feed is not reconciled.", "Service Unavailable")
			return ListCompartmentChangesV1503ApplicationProblemPlusJSONResponse{
				ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
			}, nil
		}
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return ListCompartmentChangesV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	content := make([]ChangeEntry, 0, len(page.Entries))
	for _, entry := range page.Entries {
		kind := ChangeEntryKindPut
		switch entry.Kind {
		case "tombstone":
			kind = ChangeEntryKindTombstone
		case "rekey":
			kind = ChangeEntryKindRekey
		}
		eventHash := Sha256Hex(entry.EventHash)
		content = append(content, ChangeEntry{
			ChangeSeq: entry.ChangeSeq, EventHash: eventHash, Kind: kind,
			ObjectId: ObjectId(entry.ObjectID), Size: entry.Size, Version: entry.Version,
		})
	}
	return ListCompartmentChangesV1200JSONResponse(ChangePage{
		Content: content, HasMore: page.HasMore, HeadChangeSeq: page.HeadChangeSeq,
		NextCursor: page.NextCursor, RestoreEpoch: page.RestoreEpoch,
	}), nil
}
func (c *Controller) ListCollaboratorsV1(ctx context.Context, request ListCollaboratorsV1RequestObject) (ListCollaboratorsV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return ListCollaboratorsV1401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body}}, nil
	}
	page, size, valid := pagination(request.Params.Page, request.Params.Size)
	if !valid {
		body := problemDetail(400, "invalid_input", "The pagination parameters are invalid.", "Bad Request")
		return ListCollaboratorsV1400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body)}, nil
	}
	entries, total, err := c.store.ListCollaboratorsContext(ctx, account, request.VaultId, request.CompartmentId, page, size)
	if err != nil {
		if errors.Is(err, hosted.ErrForbidden) {
			body := problemDetail(403, "forbidden", "The account is not the vault owner.", "Forbidden")
			return ListCollaboratorsV1403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: baseapi.ForbiddenApplicationProblemPlusJSONResponse(body)}, nil
		}
		if errors.Is(err, hosted.ErrNotFound) {
			body := problemDetail(404, "not_found", "The compartment was not found.", "Not Found")
			return ListCollaboratorsV1404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body)}, nil
		}
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return ListCollaboratorsV1503ApplicationProblemPlusJSONResponse{ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body}}, nil
	}
	content := make([]Collaborator, 0, len(entries))
	for _, entry := range entries {
		raw, decodeErr := hex.DecodeString(entry.AccountID)
		if decodeErr != nil || len(raw) != 16 {
			continue
		}
		var id openapi_types.UUID
		copy(id[:], raw)
		content = append(content, Collaborator{AccountId: id, DisplayName: entry.DisplayName, AddedAt: entry.AddedAt})
	}
	return ListCollaboratorsV1200JSONResponse(CollaboratorPage{Content: content, TotalElements: total, Page: page, Size: size}), nil
}
func (c *Controller) RemoveCollaboratorV1(ctx context.Context, request RemoveCollaboratorV1RequestObject) (RemoveCollaboratorV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return RemoveCollaboratorV1401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body}}, nil
	}
	accountID := hex.EncodeToString(request.AccountId[:])
	err := c.store.RemoveCollaboratorContext(ctx, account, request.VaultId, request.CompartmentId, accountID, stepUpFrom(ctx))
	if err != nil {
		switch {
		case errors.Is(err, hosted.ErrStepUpRequired):
			body := problemDetail(401, "step_up_required", "Recent authentication is required.", "Unauthorized")
			return RemoveCollaboratorV1401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body}}, nil
		case errors.Is(err, hosted.ErrForbidden):
			body := problemDetail(403, "forbidden", "The account is not the vault owner.", "Forbidden")
			return RemoveCollaboratorV1403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: baseapi.ForbiddenApplicationProblemPlusJSONResponse(body)}, nil
		case errors.Is(err, hosted.ErrNotFound):
			body := problemDetail(404, "not_found", "The compartment or collaborator was not found.", "Not Found")
			return RemoveCollaboratorV1404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body)}, nil
		default:
			body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
			return RemoveCollaboratorV1503ApplicationProblemPlusJSONResponse{ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body}}, nil
		}
	}
	return RemoveCollaboratorV1204Response{}, nil
}
func (c *Controller) AddCollaboratorV1(ctx context.Context, request AddCollaboratorV1RequestObject) (AddCollaboratorV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return AddCollaboratorV1401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body}}, nil
	}
	accountID := hex.EncodeToString(request.AccountId[:])
	err := c.store.AddCollaboratorContext(ctx, account, request.VaultId, request.CompartmentId, accountID, stepUpFrom(ctx))
	if err != nil {
		switch {
		case errors.Is(err, hosted.ErrStepUpRequired):
			body := problemDetail(401, "step_up_required", "Recent authentication is required.", "Unauthorized")
			return AddCollaboratorV1401ApplicationProblemPlusJSONResponse{UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body}}, nil
		case errors.Is(err, hosted.ErrForbidden):
			body := problemDetail(403, "forbidden", "The account is not the vault owner.", "Forbidden")
			return AddCollaboratorV1403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: baseapi.ForbiddenApplicationProblemPlusJSONResponse(body)}, nil
		case errors.Is(err, hosted.ErrNotFound):
			body := problemDetail(404, "not_found", "The compartment was not found.", "Not Found")
			return AddCollaboratorV1404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body)}, nil
		default:
			body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
			return AddCollaboratorV1503ApplicationProblemPlusJSONResponse{ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body}}, nil
		}
	}
	return AddCollaboratorV1204Response{}, nil
}
func (c *Controller) ListObjectsV1(ctx context.Context, request ListObjectsV1RequestObject) (ListObjectsV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return ListObjectsV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	page, size, valid := pagination(request.Params.Page, request.Params.Size)
	if !valid {
		body := problemDetail(400, "invalid_input", "The pagination parameters are invalid.", "Bad Request")
		return ListObjectsV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	objects, err := c.store.ListObjectsContext(ctx, account, request.VaultId)
	if err != nil {
		body := problemDetail(404, "not_found", "The vault was not found.", "Not Found")
		return ListObjectsV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	content := make([]ObjectSummary, 0, len(objects))
	for _, object := range objects {
		var pendingSince *time.Time
		if object.RotationPending && !object.RotationPendingSince.IsZero() {
			value := object.RotationPendingSince
			pendingSince = &value
		}
		content = append(content, ObjectSummary{
			BodySha256: Sha256Hex(hex.EncodeToString(object.BodySHA256[:])),
			ObjectId:   object.ObjectID, RotationPending: object.RotationPending,
			RotationPendingSince: pendingSince,
			Size:                 object.Size, State: ObjectSummaryStateActive,
			UpdatedAt: object.UpdatedAt, Version: object.Version,
		})
	}
	start, end := pageBounds(page, size, len(content))
	return ListObjectsV1200JSONResponse(ObjectPage{Content: content[start:end], Page: page, Size: size, TotalElements: int64(len(content))}), nil
}
func (c *Controller) DeleteObjectV1(ctx context.Context, request DeleteObjectV1RequestObject) (DeleteObjectV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return DeleteObjectV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if len(request.ObjectId) > len("item.") && request.ObjectId[:len("item.")] == "item." {
		body := problemDetail(422, "use_tombstone", "Delete an item by writing a tombstone event, not with this delete operation.", "Unprocessable Entity")
		return DeleteObjectV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	if err := c.store.DeleteObjectContext(ctx, account, request.VaultId, request.ObjectId); err != nil {
		body := problemDetail(404, "not_found", "The compartment was not found.", "Not Found")
		return DeleteObjectV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	return DeleteObjectV1204Response{}, nil
}
func (c *Controller) PruneObjectVersionsV1(ctx context.Context, request PruneObjectVersionsV1RequestObject) (PruneObjectVersionsV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return PruneObjectVersionsV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if err := c.store.Prune(ctx, account, request.VaultId, request.ObjectId, uint64(request.Params.BeforeVersion), 30*24*60*60); err != nil {
		if errors.Is(err, hosted.ErrRetentionFloor) {
			body := problemDetail(409, "retention_floor", "The requested prune reaches the retention floor.", "Conflict")
			return PruneObjectVersionsV1409ApplicationProblemPlusJSONResponse(body), nil
		}
		if errors.Is(err, hosted.ErrInvalidObject) {
			body := problemDetail(400, "invalid_input", "The beforeVersion is greater than the current version.", "Bad Request")
			return PruneObjectVersionsV1400ApplicationProblemPlusJSONResponse{
				BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
			}, nil
		}
		body := problemDetail(404, "not_found", "The object was not found.", "Not Found")
		return PruneObjectVersionsV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	return PruneObjectVersionsV1200JSONResponse(PruneResult{DeletedVersions: 0, FreedBytes: 0}), nil
}
func (c *Controller) ListObjectVersionsV1(ctx context.Context, request ListObjectVersionsV1RequestObject) (ListObjectVersionsV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return ListObjectVersionsV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	page, size, valid := pagination(request.Params.Page, request.Params.Size)
	if !valid {
		body := problemDetail(400, "invalid_input", "The pagination parameters are invalid.", "Bad Request")
		return ListObjectVersionsV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	versions, total, err := c.store.ListObjectVersionsContext(ctx, account, request.VaultId, request.ObjectId, page, size)
	if err != nil {
		body := versionHistoryProblem(err)
		switch body.Status {
		case 401:
			return ListObjectVersionsV1401ApplicationProblemPlusJSONResponse{
				UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
			}, nil
		case 403:
			return ListObjectVersionsV1403ApplicationProblemPlusJSONResponse{
				ForbiddenApplicationProblemPlusJSONResponse: baseapi.ForbiddenApplicationProblemPlusJSONResponse(body),
			}, nil
		case 404:
			return ListObjectVersionsV1404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
			}, nil
		default:
			return ListObjectVersionsV1503ApplicationProblemPlusJSONResponse{
				ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
			}, nil
		}
	}
	content := make([]VersionSummary, 0, len(versions))
	for _, v := range versions {
		operation := VersionSummaryOperationPut
		if v.Operation == "delete" {
			operation = VersionSummaryOperationDelete
		}
		content = append(content, VersionSummary{
			BodySha256: Sha256Hex(hex.EncodeToString(v.BodySHA256[:])),
			CreatedAt:  v.CreatedAt, Operation: operation, Size: v.Size,
			Version: int(v.Version),
		})
	}
	return ListObjectVersionsV1200JSONResponse(VersionPage{
		Content: content, Page: page, Size: size, TotalElements: total,
	}), nil
}
func (c *Controller) GetObjectVersionV1(ctx context.Context, request GetObjectVersionV1RequestObject) (GetObjectVersionV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return GetObjectVersionV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	body, err := c.store.GetObjectVersionContext(ctx, account, request.VaultId, request.ObjectId, uint64(request.Version))
	if err != nil {
		detail := versionHistoryProblem(err)
		switch detail.Status {
		case 401:
			return GetObjectVersionV1401ApplicationProblemPlusJSONResponse{
				UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: detail},
			}, nil
		case 403:
			return GetObjectVersionV1403ApplicationProblemPlusJSONResponse{
				ForbiddenApplicationProblemPlusJSONResponse: baseapi.ForbiddenApplicationProblemPlusJSONResponse(detail),
			}, nil
		case 404:
			return GetObjectVersionV1404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(detail),
			}, nil
		default:
			return GetObjectVersionV1503ApplicationProblemPlusJSONResponse{
				ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: detail},
			}, nil
		}
	}
	sum := sha256.Sum256(body)
	etag := hosted.FormatVersionETag(uint64(request.Version))
	hash := hex.EncodeToString(sum[:])
	return GetObjectVersionV1200ApplicationvndForeversafeObjectResponse{
		Body: bytes.NewReader(body),
		Headers: GetObjectVersionV1200ResponseHeaders{
			ETag: &etag, ForeversafeBodySha256: &hash,
		},
		ContentLength: int64(len(body)),
	}, nil
}

func versionHistoryProblem(err error) baseapi.ProblemDetail {
	switch {
	case errors.Is(err, hosted.ErrUnauthorized):
		return problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
	case errors.Is(err, hosted.ErrForbidden):
		return problemDetail(403, "forbidden", "The account lacks permission for the object.", "Forbidden")
	case errors.Is(err, hosted.ErrNotFound):
		return problemDetail(404, "not_found", "The object or version was not found.", "Not Found")
	default:
		return problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
	}
}

func (c *Controller) CancelOwnerReplacementV1(ctx context.Context, request CancelOwnerReplacementV1RequestObject) (CancelOwnerReplacementV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return CancelOwnerReplacementV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if request.Body == nil {
		body := problemDetail(400, "invalid_input", "The cancellation request is invalid.", "Bad Request")
		return CancelOwnerReplacementV1400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: baseapi.BadRequestApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	if len(request.Body.Signature) != 3309 {
		body := problemDetail(422, "unauthorised_signer", "The cancellation signature is invalid.", "Unprocessable Entity")
		return CancelOwnerReplacementV1422ApplicationProblemPlusJSONResponse{
			UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	if err := c.store.CancelOwnerReplacementContext(ctx, account, request.VaultId, request.Body.PendingSha256, request.Body.Signature); err != nil {
		switch {
		case errors.Is(err, hosted.ErrNotFound):
			body := problemDetail(404, "not_found", "The pending owner replacement was not found.", "Not Found")
			return CancelOwnerReplacementV1404ApplicationProblemPlusJSONResponse{
				NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
			}, nil
		case errors.Is(err, hosted.ErrUnauthorizedSigner), errors.Is(err, hosted.ErrInvalidObject):
			body := problemDetail(422, "unauthorised_signer", "The cancellation signature is invalid.", "Unprocessable Entity")
			return CancelOwnerReplacementV1422ApplicationProblemPlusJSONResponse{
				UnprocessableEntityApplicationProblemPlusJSONResponse: baseapi.UnprocessableEntityApplicationProblemPlusJSONResponse(body),
			}, nil
		}
		body := problemDetail(503, "service_unavailable", "The hosted service is unavailable.", "Service Unavailable")
		return CancelOwnerReplacementV1503ApplicationProblemPlusJSONResponse{
			ServiceUnavailableApplicationProblemPlusJSONResponse: baseapi.ServiceUnavailableApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	return CancelOwnerReplacementV1204Response{}, nil
}
func (c *Controller) RestoreVaultV1(ctx context.Context, request RestoreVaultV1RequestObject) (RestoreVaultV1ResponseObject, error) {
	account := accountFrom(ctx)
	if account == "" {
		body := problemDetail(401, "unauthenticated", "Authentication is required.", "Unauthorized")
		return RestoreVaultV1401ApplicationProblemPlusJSONResponse{
			UnauthorizedApplicationProblemPlusJSONResponse: baseapi.UnauthorizedApplicationProblemPlusJSONResponse{Body: body},
		}, nil
	}
	if err := c.store.RestoreVault(ctx, request.VaultId, account); err != nil {
		body := problemDetail(404, "not_found", "The vault was not found or was not deleted.", "Not Found")
		return RestoreVaultV1404ApplicationProblemPlusJSONResponse{
			NotFoundApplicationProblemPlusJSONResponse: baseapi.NotFoundApplicationProblemPlusJSONResponse(body),
		}, nil
	}
	return RestoreVaultV1204Response{}, nil
}
