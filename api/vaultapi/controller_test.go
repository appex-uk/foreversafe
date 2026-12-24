package vaultapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/appexuk/foreversafe/api/vaultapi"
	"github.com/appexuk/foreversafe/internal/authz"
	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/hosted"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/testfixture"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type strictFixture struct {
	t *testing.T
}

const strictCommitVaultID = "03030303030303030303030303030303"

var strictAuditPayload = testfixture.AuditPayload

func strictRootWithPolicy(body string) string {
	return testfixture.RootWithPolicy(body)
}

func strictInvalidRootContent(body []byte) []byte {
	return bytes.Replace(body, []byte(`"content":{"nonce":"`+strings.Repeat("A", 32)+`"`), []byte(`"content":{"nonce":""`), 1)
}

func strictInvalidRootAudit(body []byte) []byte {
	return bytes.Replace(body, []byte(`"audit":[{"seq":0`), []byte(`"audit":[{"seq":1`), 1)
}

func strictInvalidRootAuditPayload(body []byte) []byte {
	return bytes.Replace(body, []byte(`"payload":"`+strictAuditPayload+`"`), []byte(`"payload":"AA"`), 1)
}

func strictInvalidRootAuditLink(body []byte) []byte {
	return bytes.Replace(body, []byte(`"prev":"`+strings.Repeat("A", 43)+`"`), []byte(`"prev":"AQ`+strings.Repeat("A", 41)+`"`), 1)
}

func strictCreationRoot(t *testing.T, vaultID string) []byte {
	t.Helper()
	id, err := hex.DecodeString(vaultID)
	if err != nil || len(id) != 16 {
		t.Fatalf("invalid fixture vault ID %q: %v", vaultID, err)
	}
	return []byte(strictRootWithPolicy(fmt.Sprintf(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":%q}`, base64.RawURLEncoding.EncodeToString(id))))
}

func strictCommitRootPayload(t *testing.T) string {
	t.Helper()
	root := strictCreationRoot(t, strictCommitVaultID)
	body, err := json.Marshal(vaultapi.CommitRequest{Entries: []vaultapi.CommitEntry{
		{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestStrictObjectRequestTypes(t *testing.T) {
	t.Parallel()
	var _ vaultapi.StrictServerInterface = (*strictFixture)(nil)
}

func (f *strictFixture) LookupAccountV1(context.Context, vaultapi.LookupAccountV1RequestObject) (vaultapi.LookupAccountV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) GetLimitsV1(context.Context, vaultapi.GetLimitsV1RequestObject) (vaultapi.GetLimitsV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) ListVaultsV1(context.Context, vaultapi.ListVaultsV1RequestObject) (vaultapi.ListVaultsV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) CreateVaultV1(context.Context, vaultapi.CreateVaultV1RequestObject) (vaultapi.CreateVaultV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) DeleteVaultV1(context.Context, vaultapi.DeleteVaultV1RequestObject) (vaultapi.DeleteVaultV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) GetVaultV1(context.Context, vaultapi.GetVaultV1RequestObject) (vaultapi.GetVaultV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) ActivateVaultV1(context.Context, vaultapi.ActivateVaultV1RequestObject) (vaultapi.ActivateVaultV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) CommitV1(context.Context, vaultapi.CommitV1RequestObject) (vaultapi.CommitV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) ListCompartmentAuditV1(context.Context, vaultapi.ListCompartmentAuditV1RequestObject) (vaultapi.ListCompartmentAuditV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) ListCompartmentChangesV1(context.Context, vaultapi.ListCompartmentChangesV1RequestObject) (vaultapi.ListCompartmentChangesV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) ListCollaboratorsV1(context.Context, vaultapi.ListCollaboratorsV1RequestObject) (vaultapi.ListCollaboratorsV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) RemoveCollaboratorV1(context.Context, vaultapi.RemoveCollaboratorV1RequestObject) (vaultapi.RemoveCollaboratorV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) AddCollaboratorV1(context.Context, vaultapi.AddCollaboratorV1RequestObject) (vaultapi.AddCollaboratorV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) ListObjectsV1(context.Context, vaultapi.ListObjectsV1RequestObject) (vaultapi.ListObjectsV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) DeleteObjectV1(context.Context, vaultapi.DeleteObjectV1RequestObject) (vaultapi.DeleteObjectV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) GetObjectV1(context.Context, vaultapi.GetObjectV1RequestObject) (vaultapi.GetObjectV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) PutObjectV1(context.Context, vaultapi.PutObjectV1RequestObject) (vaultapi.PutObjectV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) PruneObjectVersionsV1(context.Context, vaultapi.PruneObjectVersionsV1RequestObject) (vaultapi.PruneObjectVersionsV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) ListObjectVersionsV1(context.Context, vaultapi.ListObjectVersionsV1RequestObject) (vaultapi.ListObjectVersionsV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) GetObjectVersionV1(context.Context, vaultapi.GetObjectVersionV1RequestObject) (vaultapi.GetObjectVersionV1ResponseObject, error) {
	return nil, nil
}
func (f *strictFixture) CancelOwnerReplacementV1(context.Context, vaultapi.CancelOwnerReplacementV1RequestObject) (vaultapi.CancelOwnerReplacementV1ResponseObject, error) {
	return nil, nil
}

func TestStrictAccountLookupFailClosed(t *testing.T) {
	t.Parallel()

	controller := vaultapi.NewController(hosted.NewStore())
	for _, tc := range []struct {
		name    string
		account string
	}{
		{
			name: "unauthenticated",
		},
		{
			name:    "directory unavailable",
			account: "owner",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			if tc.account != "" {
				ctx = vaultapi.WithAccount(ctx, tc.account)
			}
			response, err := controller.LookupAccountV1(ctx, vaultapi.LookupAccountV1RequestObject{
				Body: &vaultapi.LookupAccountV1JSONRequestBody{Handle: "owner@example.test"},
			})
			if err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "unauthenticated":
				if _, ok := response.(vaultapi.LookupAccountV1401ApplicationProblemPlusJSONResponse); !ok {
					t.Fatalf("lookup response = %T, want 401", response)
				}
			case "directory unavailable":
				if _, ok := response.(vaultapi.LookupAccountV1503ApplicationProblemPlusJSONResponse); !ok {
					t.Fatalf("lookup response = %T, want 503", response)
				}
			}
		})
	}
}

func TestStrictOwnerReplacementCancellation(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	response, err := controller.CancelOwnerReplacementV1(ctx, vaultapi.CancelOwnerReplacementV1RequestObject{
		VaultId: strictCommitVaultID,
		Body: &vaultapi.CancelOwnerReplacementV1JSONRequestBody{
			PendingSha256: strings.Repeat("a", 64),
			Signature:     make([]byte, 3309),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := response.(vaultapi.CancelOwnerReplacementV1404ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("cancellation response = %T, want 404", response)
	}
}
func (f *strictFixture) RestoreVaultV1(context.Context, vaultapi.RestoreVaultV1RequestObject) (vaultapi.RestoreVaultV1ResponseObject, error) {
	return nil, nil
}

func TestOpaqueMediaTypeContract(t *testing.T) {
	t.Parallel()
	spec, err := vaultapi.GetSwagger()
	if err != nil {
		t.Fatal(err)
	}
	operation := spec.Paths.Find("/api/v1/vaults/{vaultId}/objects/{objectId}")
	if operation == nil || operation.Put == nil {
		t.Fatal("object PUT operation missing")
	}
	body := operation.Put.RequestBody.Value.Content
	if !strings.Contains(body["application/vnd.foreversafe.object"].Schema.Ref, "OpaqueBody") {
		t.Fatal("object PUT media type lost")
	}
}

func TestStrictObjectControllerRoundTrip(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	asterisk := vaultapi.PutObjectV1ParamsIfNoneMatchAsterisk
	put, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{
			IdempotencyKey: "key-1",
			IfNoneMatch:    &asterisk,
		},
		Body: strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"ok"}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	created, ok := put.(vaultapi.PutObjectV1201JSONResponse)
	if !ok || created.Headers.ETag == nil || *created.Headers.ETag != `"1"` {
		t.Fatalf("put response = %T", put)
	}
	got, err := controller.GetObjectV1(ctx, vaultapi.GetObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
	})
	if err != nil {
		t.Fatal(err)
	}
	okResponse, ok := got.(vaultapi.GetObjectV1200ApplicationvndForeversafeObjectResponse)
	if !ok {
		t.Fatalf("get response = %T", got)
	}
	body, err := io.ReadAll(okResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"ok"}`) {
		t.Fatalf("body = %q", body)
	}
}

func TestStrictWritePreconditionAndStaleConflict(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")

	missing, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "missing"},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := missing.(vaultapi.PutObjectV1428ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("missing precondition response = %T", missing)
	}

	asterisk := vaultapi.PutObjectV1ParamsIfNoneMatchAsterisk
	if _, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "create", IfNoneMatch: &asterisk},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)),
	}); err != nil {
		t.Fatal(err)
	}
	replay, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "create", IfNoneMatch: &asterisk},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	replayResponse, ok := replay.(vaultapi.PutObjectV1201JSONResponse)
	if !ok || replayResponse.Body.Version != 1 {
		t.Fatalf("idempotent replay = %T %+v", replay, replayResponse)
	}
	mismatch, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "create", IfNoneMatch: &asterisk},
		Body:   strings.NewReader(`{"v":different}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mismatch.(vaultapi.PutObjectV1422ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("idempotency mismatch response = %T", mismatch)
	}
	match := `"99"`
	stale, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "stale", IfMatch: &match},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":2}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	conflict, ok := stale.(vaultapi.PutObjectV1409ApplicationProblemPlusJSONResponse)
	if !ok {
		t.Fatalf("stale response = %T", stale)
	}
	if conflict.CurrentVersion == nil || *conflict.CurrentVersion != 1 {
		t.Fatalf("stale currentVersion = %v", conflict.CurrentVersion)
	}
}

func TestStrictObjectRelationshipProblem(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.PutObject("owner", "root-key", "01010101010101010101010101010101", "root", []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","root":true}`)), 0, true)
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.SetAccount("other", authz.AccountActive)
	policy.CreateVault("01010101010101010101010101010101", "owner")
	store.SetAuthorization(policy)
	controller := vaultapi.NewController(store)

	ctx := vaultapi.WithAccount(context.Background(), "other")
	got, err := controller.GetObjectV1(ctx, vaultapi.GetObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.(vaultapi.GetObjectV1404ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("unrelated root response = %T", got)
	}
}

func TestStrictObjectVersionControllerRoundTrip(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	asterisk := vaultapi.PutObjectV1ParamsIfNoneMatchAsterisk
	if _, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "v1", IfNoneMatch: &asterisk},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)),
	}); err != nil {
		t.Fatal(err)
	}
	match := `"1"`
	if _, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "v2", IfMatch: &match},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":2}`)),
	}); err != nil {
		t.Fatal(err)
	}
	list, err := controller.ListObjectVersionsV1(ctx, vaultapi.ListObjectVersionsV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
	})
	if err != nil {
		t.Fatal(err)
	}
	page, ok := list.(vaultapi.ListObjectVersionsV1200JSONResponse)
	if !ok {
		t.Fatalf("list response = %T", list)
	}
	if len(page.Content) != 2 || page.Content[0].Version != 2 {
		t.Fatalf("version page = %+v", page)
	}
	got, err := controller.GetObjectVersionV1(ctx, vaultapi.GetObjectVersionV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root", Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	response, ok := got.(vaultapi.GetObjectVersionV1200ApplicationvndForeversafeObjectResponse)
	if !ok {
		t.Fatalf("get version response = %T", got)
	}
	if response.Headers.ETag == nil || *response.Headers.ETag != `"1"` {
		t.Fatalf("get version ETag = %v", response.Headers.ETag)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`) {
		t.Fatalf("version body = %q", body)
	}
}

func TestStrictHTTPVersionPagination(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	root := strictCreationRoot(t, strictCommitVaultID)
	for i := uint64(0); i < 3; i++ {
		if _, err := store.PutObject("owner", fmt.Sprintf("key-%d", i), strictCommitVaultID, "root", root, i, i == 0); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	for _, tc := range []struct {
		name, query string
		page, size  int
		versions    []int
	}{
		{"first", "?page=0&size=2", 0, 2, []int{3, 2}},
		{"last", "?page=1&size=2", 1, 2, []int{1}},
		{"past end", "?page=2&size=2", 2, 2, []int{}},
		{"large offset", "?page=30000000&size=100", 30000000, 100, []int{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/vaults/"+strictCommitVaultID+"/objects/root/versions"+tc.query, nil)
			req.Header.Set("X-Foreversafe-Account", "owner")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var page vaultapi.VersionPage
			if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("page response = %d %s, %v", rec.Code, rec.Body.String(), err)
			}
			if page.TotalElements != 3 || page.Page != tc.page || page.Size != tc.size || len(page.Content) != len(tc.versions) {
				t.Fatalf("page = %+v", page)
			}
			for i, want := range tc.versions {
				if page.Content[i].Version != want {
					t.Fatalf("version[%d] = %d, want %d", i, page.Content[i].Version, want)
				}
			}
		})
	}
}

func TestStrictHTTPPaginationRejectsInvalidInputs(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	for _, route := range []string{
		"/api/v1/vaults",
		"/api/v1/vaults/" + strictCommitVaultID + "/objects",
		"/api/v1/vaults/" + strictCommitVaultID + "/objects/root/versions",
	} {
		for _, query := range []string{"?page=-1", "?size=0", "?size=101"} {
			t.Run(route+query, func(t *testing.T) {
				t.Parallel()
				req := httptest.NewRequest(http.MethodGet, route+query, nil)
				req.Header.Set("X-Foreversafe-Account", "owner")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadRequest || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
					t.Fatalf("response = %d %q: %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
				}
			})
		}
	}
}

func TestStrictHTTPLargePagination(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	if _, err := store.PutObject("owner", "initial", strictCommitVaultID, "root", strictCreationRoot(t, strictCommitVaultID), 0, true); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	for _, route := range []string{
		"/api/v1/vaults",
		"/api/v1/vaults/" + strictCommitVaultID + "/objects",
		"/api/v1/vaults/" + strictCommitVaultID + "/objects/root/versions",
	} {
		t.Run(route, func(t *testing.T) {
			t.Parallel()
			query := "?page=" + strconv.Itoa(int(^uint(0)>>1)) + "&size=100"
			req := httptest.NewRequest(http.MethodGet, route+query, nil)
			req.Header.Set("X-Foreversafe-Account", "owner")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var page struct {
				Content       []json.RawMessage `json:"content"`
				TotalElements int64             `json:"totalElements"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK ||
				page.TotalElements != 1 || page.Content == nil || len(page.Content) != 0 {
				t.Fatalf("large page = %d %s, %v", rec.Code, rec.Body.String(), err)
			}
		})
	}
}

func TestStrictObjectControllerProblemResponses(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	controller := vaultapi.NewController(store)

	got, err := controller.GetObjectV1(context.Background(), vaultapi.GetObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.(vaultapi.GetObjectV1401ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("unauthorized response = %T", got)
	}

	ctx := vaultapi.WithAccount(context.Background(), "owner")
	asterisk := vaultapi.PutObjectV1ParamsIfNoneMatchAsterisk
	if _, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "first", IfNoneMatch: &asterisk},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"first"}`)),
	}); err != nil {
		t.Fatal(err)
	}
	match := `"2"`
	conflict, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "second", IfMatch: &match},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"stale"}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conflict.(vaultapi.PutObjectV1409ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("conflict response = %T", conflict)
	}
}

func TestStrictHTTPObjectRoutes(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	controller := vaultapi.NewController(store)
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, controller)
	server := httptest.NewServer(mux)
	defer server.Close()

	put, err := http.NewRequest(http.MethodPut, server.URL+"/api/v1/vaults/01010101010101010101010101010101/objects/root", strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"http"}`)))
	if err != nil {
		t.Fatal(err)
	}
	put.Header.Set("X-Foreversafe-Account", "owner")
	put.Header.Set("Idempotency-Key", "http-key")
	put.Header.Set("If-None-Match", "*")
	put.Header.Set("Content-Type", "application/vnd.foreversafe.object")
	resp, err := http.DefaultClient.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT status = %d", resp.StatusCode)
	}

	get, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/vaults/01010101010101010101010101010101/objects/root", nil)
	if err != nil {
		t.Fatal(err)
	}
	get.Header.Set("X-Foreversafe-Account", "owner")
	resp, err = http.DefaultClient.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"http"}`) {
		t.Fatalf("GET body = %q", body)
	}
}

type unavailableReadStore struct{ *hosted.Store }

func (s unavailableReadStore) GetObjectContext(context.Context, string, string, string) (hosted.Object, error) {
	return hosted.Object{}, hosted.ErrStorage
}

type versionErrorStore struct {
	*hosted.Store
	err error
}

func (s versionErrorStore) ListObjectVersionsContext(context.Context, string, string, string, int, int) ([]hosted.ObjectVersionInfo, int64, error) {
	return nil, 0, s.err
}

func (s versionErrorStore) GetObjectVersionContext(context.Context, string, string, string, uint64) ([]byte, error) {
	return nil, s.err
}

func TestStrictHTTPVersionProblems(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"unauthorized", hosted.ErrUnauthorized, http.StatusUnauthorized, "unauthenticated"},
		{"forbidden", hosted.ErrForbidden, http.StatusForbidden, "forbidden"},
		{"not found", hosted.ErrNotFound, http.StatusNotFound, "not_found"},
		{"storage unavailable", hosted.ErrStorage, http.StatusServiceUnavailable, "service_unavailable"},
		{"unexpected failure", errors.New("internal detail"), http.StatusServiceUnavailable, "service_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mux := http.NewServeMux()
			vaultapi.InjectHandler(mux, vaultapi.NewController(versionErrorStore{Store: hosted.NewStore(), err: tc.err}))
			for _, suffix := range []string{"", "/1"} {
				req := httptest.NewRequest(http.MethodGet, "/api/v1/vaults/"+strictCommitVaultID+"/objects/root/versions"+suffix, nil)
				req.Header.Set("X-Foreversafe-Account", "owner")
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != tc.status || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
					t.Fatalf("%s response = %d %q: %s", suffix, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
				}
				var problem struct {
					Code   string `json:"code"`
					Status int    `json:"status"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
					t.Fatal(err)
				}
				if problem.Code != tc.code || problem.Status != tc.status || strings.Contains(rec.Body.String(), "internal detail") {
					t.Fatalf("%s problem = %+v", suffix, problem)
				}
			}
		})
	}
}

func TestStrictHTTPHistoryAuthorization(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	itemID, body := strictCommitItem(t, 1)
	if _, err := store.PutObject("owner", "item", strictCommitVaultID, itemID, body, 0, true); err != nil {
		t.Fatal(err)
	}
	compartmentID := strings.Split(itemID, ".")[1]
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.SetAccount("collaborator", authz.AccountActive)
	policy.CreateVault(strictCommitVaultID, "owner")
	policy.CreateCompartment(strictCommitVaultID, compartmentID)
	if err := policy.AddCollaborator(compartmentID, "collaborator"); err != nil {
		t.Fatal(err)
	}
	store.SetAuthorization(policy)
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	for _, tc := range []struct {
		account, suffix string
		status          int
	}{
		{"owner", "/versions", http.StatusOK},
		{"owner", "/versions/1", http.StatusOK},
		{"collaborator", "", http.StatusOK},
		{"collaborator", "/versions", http.StatusForbidden},
		{"collaborator", "/versions/1", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/vaults/"+strictCommitVaultID+"/objects/"+itemID+tc.suffix, nil)
		req.Header.Set("X-Foreversafe-Account", tc.account)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s %s = %d: %s", tc.account, tc.suffix, rec.Code, rec.Body.String())
		}
	}
	policy.SetAccount("owner", authz.AccountSuspended)
	for _, tc := range []struct {
		suffix string
		status int
	}{
		{"/versions", http.StatusUnauthorized},
		{"/versions/1", http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/vaults/"+strictCommitVaultID+"/objects/"+itemID+tc.suffix, nil)
		req.Header.Set("X-Foreversafe-Account", "owner")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("suspended owner %s = %d: %s", tc.suffix, rec.Code, rec.Body.String())
		}
	}
	policy.SetAccount("owner", authz.AccountActive)
	policy.FailPolicyChecks()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/vaults/"+strictCommitVaultID+"/objects/"+itemID+"/versions", nil)
	req.Header.Set("X-Foreversafe-Account", "owner")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("unavailable policy = %d: %s", rec.Code, rec.Body.String())
	}
}

type conflictErrorStore struct {
	*hosted.Store
	err error
}

func (s conflictErrorStore) PutObjectContext(context.Context, string, string, string, string, []byte, uint64, bool) (hosted.WriteResult, error) {
	return hosted.WriteResult{}, s.err
}

func (s conflictErrorStore) CommitObjects(context.Context, string, string, string, []hosted.CommitEntry) ([]hosted.WriteResult, error) {
	return nil, s.err
}

func TestStrictItemFenceAndPolicyErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"restore fence", hosted.ErrRestoreFence},
		{"rotation overdue", hosted.ErrRotationOverdue},
		{"stale policy", &hosted.StalePolicyError{CurrentGeneration: 7}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			controller := vaultapi.NewController(conflictErrorStore{Store: hosted.NewStore(), err: tc.err})
			ctx := vaultapi.WithAccount(context.Background(), "owner")
			match := `"1"`
			put, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
				VaultId: "01010101010101010101010101010101", ObjectId: "root",
				Params: vaultapi.PutObjectV1Params{IdempotencyKey: "put", IfMatch: &match},
				Body:   strings.NewReader(`{}`),
			})
			if err != nil {
				t.Fatal(err)
			}
			body := []byte(`{}`)
			commit, err := controller.CommitV1(ctx, vaultapi.CommitV1RequestObject{
				VaultId: "01010101010101010101010101010101", Params: vaultapi.CommitV1Params{IdempotencyKey: "commit"},
				Body: &vaultapi.CommitV1JSONRequestBody{Entries: []vaultapi.CommitEntry{
					{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &body},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "restore fence" {
				p, ok := put.(vaultapi.PutObjectV1423ApplicationProblemPlusJSONResponse)
				if !ok || p.Code != "restore_fence" {
					t.Fatalf("PUT response = %+v", put)
				}
				c, ok := commit.(vaultapi.CommitV1423ApplicationProblemPlusJSONResponse)
				if !ok || c.Code != "restore_fence" {
					t.Fatalf("commit response = %+v", commit)
				}
			} else if tc.name == "rotation overdue" {
				p, ok := put.(vaultapi.PutObjectV1423ApplicationProblemPlusJSONResponse)
				if !ok || p.Code != "rotation_overdue" {
					t.Fatalf("PUT response = %+v", put)
				}
				c, ok := commit.(vaultapi.CommitV1423ApplicationProblemPlusJSONResponse)
				if !ok || c.Code != "rotation_overdue" {
					t.Fatalf("commit response = %+v", commit)
				}
			} else {
				p, ok := put.(vaultapi.PutObjectV1409ApplicationProblemPlusJSONResponse)
				if !ok || p.Code != "stale_policy" || p.CurrentGeneration == nil || *p.CurrentGeneration != 7 {
					t.Fatalf("PUT response = %+v", put)
				}
				c, ok := commit.(vaultapi.CommitV1409ApplicationProblemPlusJSONResponse)
				if !ok || c.Code != "stale_policy" || c.CurrentGeneration == nil || *c.CurrentGeneration != 7 {
					t.Fatalf("commit response = %+v", commit)
				}
			}
		})
	}
}

func TestStrictConflictWithoutUsableVersionFailsExplicitly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"missing snapshot", hosted.ErrVersionConflict},
		{"unrepresentable snapshot", &hosted.VersionConflictError{CurrentVersion: uint64(^uint(0)>>1) + 1}},
		{"missing generation", hosted.ErrStalePolicy},
		{"zero generation", &hosted.StalePolicyError{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			controller := vaultapi.NewController(conflictErrorStore{Store: hosted.NewStore(), err: tc.err})
			ctx := vaultapi.WithAccount(context.Background(), "owner")
			match := `"1"`
			put, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
				VaultId: "01010101010101010101010101010101", ObjectId: "root",
				Params: vaultapi.PutObjectV1Params{IdempotencyKey: "put", IfMatch: &match},
				Body:   strings.NewReader(`{"v":2}`),
			})
			if _, ok := put.(vaultapi.PutObjectV1503ApplicationProblemPlusJSONResponse); err != nil || !ok {
				t.Fatalf("PUT response = %T, %v", put, err)
			}
			body := []byte(`{"v":2}`)
			commit, err := controller.CommitV1(ctx, vaultapi.CommitV1RequestObject{
				VaultId: "01010101010101010101010101010101", Params: vaultapi.CommitV1Params{IdempotencyKey: "commit"},
				Body: &vaultapi.CommitV1JSONRequestBody{Entries: []vaultapi.CommitEntry{
					{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &body},
				}},
			})
			if _, ok := commit.(vaultapi.CommitV1503ApplicationProblemPlusJSONResponse); err != nil || !ok {
				t.Fatalf("commit response = %T, %v", commit, err)
			}
		})
	}
}

type sequenceResultStore struct{ *hosted.Store }

func (s sequenceResultStore) PutObjectContext(context.Context, string, string, string, string, []byte, uint64, bool) (hosted.WriteResult, error) {
	return hosted.WriteResult{Version: 1, ChangeSeq: 42}, nil
}

func (s sequenceResultStore) CommitObjects(context.Context, string, string, string, []hosted.CommitEntry) ([]hosted.WriteResult, error) {
	return []hosted.WriteResult{{Version: 1, ChangeSeq: 43}}, nil
}

func TestStrictWriteResponsesIncludeChangeSequence(t *testing.T) {
	t.Parallel()
	controller := vaultapi.NewController(sequenceResultStore{hosted.NewStore()})
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	create := vaultapi.PutObjectV1ParamsIfNoneMatchAsterisk
	put, err := controller.PutObjectV1(ctx, vaultapi.PutObjectV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "item.compartment.item",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "put", IfNoneMatch: &create},
		Body:   strings.NewReader(`{}`),
	})
	response, ok := put.(vaultapi.PutObjectV1201JSONResponse)
	if err != nil || !ok || response.Body.ChangeSeq != 42 {
		t.Fatalf("PUT response = %+v, %v", put, err)
	}
	body := []byte(`{}`)
	commit, err := controller.CommitV1(ctx, vaultapi.CommitV1RequestObject{
		VaultId: "01010101010101010101010101010101", Params: vaultapi.CommitV1Params{IdempotencyKey: "commit"},
		Body: &vaultapi.CommitV1JSONRequestBody{Entries: []vaultapi.CommitEntry{
			{ObjectId: "item.compartment.item", Operation: vaultapi.CommitEntryOperationPut, Body: &body},
		}},
	})
	commitResponse, ok := commit.(vaultapi.CommitV1200JSONResponse)
	if err != nil || !ok || len(commitResponse.Entries) != 1 || commitResponse.Entries[0].ChangeSeq != 43 {
		t.Fatalf("commit response = %+v, %v", commit, err)
	}
}

func TestStrictConflictDoesNotReread(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	if _, err := store.PutObject("owner", "initial", "01010101010101010101010101010101", "root", []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)), 0, true); err != nil {
		t.Fatal(err)
	}
	match := `"2"`
	response, err := vaultapi.NewController(unavailableReadStore{store}).PutObjectV1(
		vaultapi.WithAccount(context.Background(), "owner"),
		vaultapi.PutObjectV1RequestObject{VaultId: "01010101010101010101010101010101", ObjectId: "root",
			Params: vaultapi.PutObjectV1Params{IdempotencyKey: "stale", IfMatch: &match},
			Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":2}`))},
	)
	conflict, ok := response.(vaultapi.PutObjectV1409ApplicationProblemPlusJSONResponse)
	if err != nil || !ok || conflict.CurrentVersion == nil || *conflict.CurrentVersion != 1 {
		t.Fatalf("conflict with unavailable reread = %+v, %v", response, err)
	}
}

func TestConditionalHTTPContract(t *testing.T) {
	t.Parallel()
	for _, handler := range []string{"strict", "legacy"} {
		t.Run(handler, func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name     string
				match    []string
				none     []string
				want     int
				version  uint64
				conflict bool
			}{
				{name: "missing", want: 428, version: 1},
				{name: "unquoted", match: []string{"1"}, want: 400, version: 1},
				{name: "zero", match: []string{`"0"`}, want: 400, version: 1},
				{name: "leading zero", match: []string{`"01"`}, want: 400, version: 1},
				{name: "invalid quotes", match: []string{`""1"`}, want: 400, version: 1},
				{name: "overflow", match: []string{`"18446744073709551616"`}, want: 400, version: 1},
				{name: "invalid create", none: []string{`"1"`}, want: 400, version: 1},
				{name: "both preconditions", match: []string{`"1"`}, none: []string{"*"}, want: 400, version: 1},
				{name: "duplicate headers", match: []string{`"1"`, `"1"`}, want: 400, version: 1},
				{name: "stale", match: []string{`"2"`}, want: 409, version: 1, conflict: true},
				{name: "duplicate create", none: []string{"*"}, want: 409, version: 1, conflict: true},
				{name: "valid update", match: []string{`"1"`}, want: 200, version: 2},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					store := hosted.NewStore()
					store.CreateVault("01010101010101010101010101010101", "owner")
					if _, err := store.PutObject("owner", "initial", "01010101010101010101010101010101", "root", []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)), 0, true); err != nil {
						t.Fatal(err)
					}
					var h http.Handler = hosted.NewHTTPServer(store)
					if handler == "strict" {
						mux := http.NewServeMux()
						vaultapi.InjectHandler(mux, vaultapi.NewController(store))
						h = mux
					}
					path := "/api/v1/vaults/01010101010101010101010101010101/objects/root"
					req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":2}`)))
					req.Header.Set("X-Foreversafe-Account", "owner")
					req.Header.Set("Idempotency-Key", "conditional")
					req.Header.Set("Content-Type", "application/vnd.foreversafe.object")
					for _, value := range tc.match {
						req.Header.Add("If-Match", value)
					}
					for _, value := range tc.none {
						req.Header.Add("If-None-Match", value)
					}
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					if rec.Code != tc.want {
						t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
					}
					if tc.want == http.StatusBadRequest || tc.want == http.StatusPreconditionRequired {
						var problem struct {
							Code string `json:"code"`
						}
						wantCode := "invalid_input"
						if tc.want == http.StatusPreconditionRequired {
							wantCode = "precondition_required"
						}
						if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil ||
							rec.Header().Get("Content-Type") != "application/problem+json" || problem.Code != wantCode {
							t.Fatalf("problem response = %q, %q, %v", rec.Header().Get("Content-Type"), rec.Body.String(), err)
						}
					}
					if tc.conflict {
						var problem struct {
							Code           string `json:"code"`
							CurrentVersion *int   `json:"currentVersion"`
						}
						if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || problem.Code != "version_conflict" || problem.CurrentVersion == nil || *problem.CurrentVersion != 1 {
							t.Fatalf("conflict = %+v, %v", problem, err)
						}
					}
					if tc.want == http.StatusOK && rec.Header().Get("ETag") != `"2"` {
						t.Fatalf("PUT ETag = %q", rec.Header().Get("ETag"))
					}
					object, err := store.GetObject("owner", "01010101010101010101010101010101", "root")
					if err != nil || object.Version != tc.version {
						t.Fatalf("object = %+v, %v", object, err)
					}
					get := httptest.NewRequest(http.MethodGet, path, nil)
					get.Header.Set("X-Foreversafe-Account", "owner")
					rec = httptest.NewRecorder()
					h.ServeHTTP(rec, get)
					wantETag := fmt.Sprintf(`"%d"`, tc.version)
					if rec.Code != http.StatusOK || rec.Header().Get("ETag") != wantETag {
						t.Fatalf("GET = %d ETag %q, want %q", rec.Code, rec.Header().Get("ETag"), wantETag)
					}
					if tc.want == http.StatusBadRequest {
						retry := httptest.NewRequest(http.MethodPut, path, strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":2}`)))
						retry.Header.Set("X-Foreversafe-Account", "owner")
						retry.Header.Set("Idempotency-Key", "conditional")
						retry.Header.Set("Content-Type", "application/vnd.foreversafe.object")
						retry.Header.Set("If-Match", `"1"`)
						rec = httptest.NewRecorder()
						h.ServeHTTP(rec, retry)
						if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"2"` {
							t.Fatalf("retry after invalid precondition = %d, %s", rec.Code, rec.Body.String())
						}
					}
				})
			}
		})
	}
}

func TestStrictControllerUsesPostgresStore(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv("FOREVERSAFE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	ctx := context.Background()
	if err := admin.PingContext(ctx); err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	schema := fmt.Sprintf("hosted_controller_test_%d", os.Getpid())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")

	store, err := hosted.OpenPostgres(dsn + " search_path=" + schema)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVault(ctx, "05050505050505050505050505050505", "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	controller := vaultapi.NewController(store)
	asterisk := vaultapi.PutObjectV1ParamsIfNoneMatchAsterisk
	put, err := controller.PutObjectV1(vaultapi.WithAccount(ctx, "owner"), vaultapi.PutObjectV1RequestObject{
		VaultId: "05050505050505050505050505050505", ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "pg-key", IfNoneMatch: &asterisk},
		Body:   strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"BQUFBQUFBQUFBQUFBQUFBQ","opaque":"postgres"}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := put.(vaultapi.PutObjectV1201JSONResponse); !ok {
		t.Fatalf("PUT response = %T", put)
	}
	got, err := controller.GetObjectV1(vaultapi.WithAccount(ctx, "owner"), vaultapi.GetObjectV1RequestObject{
		VaultId: "05050505050505050505050505050505", ObjectId: "root",
	})
	if err != nil {
		t.Fatal(err)
	}
	okResponse, ok := got.(vaultapi.GetObjectV1200ApplicationvndForeversafeObjectResponse)
	if !ok {
		t.Fatalf("GET response = %T", got)
	}
	body, err := io.ReadAll(okResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"BQUFBQUFBQUFBQUFBQUFBQ","opaque":"postgres"}`) {
		t.Fatalf("body = %q", body)
	}
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, controller)

	pendingRequest := []byte(`{"replacement":true}`)
	if err := store.HoldOwnerReplacement(ctx, "owner", "05050505050505050505050505050505", pendingRequest, time.Now()); err != nil {
		t.Fatal(err)
	}
	pendingHash := sha256.Sum256(pendingRequest)
	var vaultID enc.VaultID
	rawVaultID, err := hex.DecodeString("05050505050505050505050505050505")
	if err != nil {
		t.Fatal(err)
	}
	copy(vaultID[:], rawVaultID)
	signature := testfixture.SignCancel(t, vaultID, pendingHash[:])
	cancelPayload, err := json.Marshal(map[string]any{
		"pendingSha256": fmt.Sprintf("%x", pendingHash),
		"signature":     base64.StdEncoding.EncodeToString(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongHashPayload, err := json.Marshal(map[string]any{
		"pendingSha256": strings.Repeat("0", 64),
		"signature":     base64.StdEncoding.EncodeToString(signature),
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongHash := httptest.NewRequest(http.MethodPost,
		"/api/v1/vaults/05050505050505050505050505050505/owner-replacement/cancel",
		bytes.NewReader(wrongHashPayload))
	wrongHash.Header.Set("X-Foreversafe-Account", "owner")
	wrongHash.Header.Set("Idempotency-Key", "pg-cancel-wrong-hash")
	wrongHash.Header.Set("Content-Type", "application/json")
	wrongHashResult := httptest.NewRecorder()
	mux.ServeHTTP(wrongHashResult, wrongHash)
	if wrongHashResult.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST cancel wrong hash = %d %s", wrongHashResult.Code, wrongHashResult.Body.String())
	}
	cancel := httptest.NewRequest(http.MethodPost,
		"/api/v1/vaults/05050505050505050505050505050505/owner-replacement/cancel",
		bytes.NewReader(cancelPayload))
	cancel.Header.Set("X-Foreversafe-Account", "owner")
	cancel.Header.Set("Idempotency-Key", "pg-cancel")
	cancel.Header.Set("Content-Type", "application/json")
	cancelResult := httptest.NewRecorder()
	mux.ServeHTTP(cancelResult, cancel)
	if cancelResult.Code != http.StatusNoContent {
		t.Fatalf("POST cancel = %d %s", cancelResult.Code, cancelResult.Body.String())
	}
	replay := httptest.NewRequest(http.MethodPost,
		"/api/v1/vaults/05050505050505050505050505050505/owner-replacement/cancel",
		bytes.NewReader(cancelPayload))
	replay.Header.Set("X-Foreversafe-Account", "owner")
	replay.Header.Set("Idempotency-Key", "pg-cancel-replay")
	replay.Header.Set("Content-Type", "application/json")
	replayResult := httptest.NewRecorder()
	mux.ServeHTTP(replayResult, replay)
	if replayResult.Code != http.StatusNotFound {
		t.Fatalf("POST cancel replay = %d %s", replayResult.Code, replayResult.Body.String())
	}

	for version := uint64(1); version < 3; version++ {
		if _, err := store.PutObject(ctx, "owner", fmt.Sprintf("pg-page-%d", version), "05050505050505050505050505050505", "root", body, version, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		query string
		count int
	}{
		{"?page=0&size=2", 2},
		{"?page=1&size=2", 1},
		{"?page=2&size=2", 0},
		{"?page=30000000&size=100", 0},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/vaults/05050505050505050505050505050505/objects/root/versions"+tc.query, nil)
		req.Header.Set("X-Foreversafe-Account", "owner")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var page vaultapi.VersionPage
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != http.StatusOK ||
			page.TotalElements != 3 || len(page.Content) != tc.count {
			t.Fatalf("PostgreSQL page %s = %d %s, %v", tc.query, rec.Code, rec.Body.String(), err)
		}
	}
}

func TestStrictHTTPAccountLookupRateLimit(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))

	for i := 1; i <= 11; i++ {
		body := strings.NewReader(`{"handle":"owner@example.test"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/account-lookups", body)
		req.Header.Set("X-Foreversafe-Account", "owner")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if i <= 10 {
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("lookup %d status = %d %s", i, rec.Code, rec.Body.String())
			}
		} else if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60" {
			t.Fatalf("lookup %d status = %d retry=%q body=%s", i, rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
		}
	}
}

func TestStrictPruneRetentionRules(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	root := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`))
	if _, err := store.PutObject("owner", "prune-root", "01010101010101010101010101010101", "root", root, 0, true); err != nil {
		t.Fatal(err)
	}
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")

	greater, err := controller.PruneObjectVersionsV1(ctx, vaultapi.PruneObjectVersionsV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PruneObjectVersionsV1Params{BeforeVersion: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := greater.(vaultapi.PruneObjectVersionsV1400ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("before greater response = %T", greater)
	}

	latest, err := controller.PruneObjectVersionsV1(ctx, vaultapi.PruneObjectVersionsV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PruneObjectVersionsV1Params{BeforeVersion: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := latest.(vaultapi.PruneObjectVersionsV1409ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("latest prune response = %T", latest)
	}
}

func TestStrictLifecycleMethods(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	controller := vaultapi.NewController(store)

	unauth, err := controller.DeleteVaultV1(context.Background(), vaultapi.DeleteVaultV1RequestObject{VaultId: "01010101010101010101010101010101"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := unauth.(vaultapi.DeleteVaultV1401ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("delete unauthenticated = %T", unauth)
	}

	ctx := vaultapi.WithAccount(context.Background(), "owner")
	deleted, err := controller.DeleteVaultV1(ctx, vaultapi.DeleteVaultV1RequestObject{VaultId: "01010101010101010101010101010101"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := deleted.(vaultapi.DeleteVaultV1204Response); !ok {
		t.Fatalf("delete response = %T", deleted)
	}
	restored, err := controller.RestoreVaultV1(ctx, vaultapi.RestoreVaultV1RequestObject{VaultId: "01010101010101010101010101010101"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := restored.(vaultapi.RestoreVaultV1204Response); !ok {
		t.Fatalf("restore response = %T", restored)
	}

	if _, err := store.PutObject("owner", "lifecycle-key", "01010101010101010101010101010101", "root", []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","first":true}`)), 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject("owner", "lifecycle-prune-next", "01010101010101010101010101010101", "root", []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","second":true}`)), 1, false); err != nil {
		t.Fatal(err)
	}
	pruned, err := controller.PruneObjectVersionsV1(ctx, vaultapi.PruneObjectVersionsV1RequestObject{
		VaultId: "01010101010101010101010101010101", ObjectId: "root",
		Params: vaultapi.PruneObjectVersionsV1Params{BeforeVersion: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pruned.(vaultapi.PruneObjectVersionsV1409ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("latest prune response = %T", pruned)
	}
}

func TestStrictDeleteItemUsesTombstone(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	itemID, itemBody := strictCommitItem(t, 1)
	if _, err := store.PutObject("owner", "item", strictCommitVaultID, itemID, itemBody, 0, true); err != nil {
		t.Fatalf("create item: %v", err)
	}
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	response, err := controller.DeleteObjectV1(ctx, vaultapi.DeleteObjectV1RequestObject{
		VaultId: strictCommitVaultID, ObjectId: itemID,
	})
	if err != nil {
		t.Fatal(err)
	}
	problem, ok := response.(vaultapi.DeleteObjectV1422ApplicationProblemPlusJSONResponse)
	if !ok || problem.Code != "use_tombstone" {
		t.Fatalf("item DELETE response = %T %+v", response, response)
	}
	if _, err := store.GetObject("owner", strictCommitVaultID, itemID); err != nil {
		t.Fatalf("item changed after rejected DELETE: %v", err)
	}
}

func TestStrictRotationPendingHeader(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	compartmentID := strictCommitCompartmentID()
	compartment := recordchain.FormatUUID(compartmentID)
	store.CreateCompartment(strictCommitVaultID, compartment)
	itemID, itemBody := strictCommitItem(t, 1)
	if _, err := store.PutObject("owner", "item", strictCommitVaultID, itemID, itemBody, 0, true); err != nil {
		t.Fatalf("put item: %v", err)
	}
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithStepUp(vaultapi.WithAccount(context.Background(), "owner"), true)

	before, err := controller.GetObjectV1(ctx, vaultapi.GetObjectV1RequestObject{
		VaultId: strictCommitVaultID, ObjectId: itemID,
	})
	if err != nil {
		t.Fatal(err)
	}
	beforeResponse, ok := before.(vaultapi.GetObjectV1200ApplicationvndForeversafeObjectResponse)
	if !ok {
		t.Fatalf("before response = %T", before)
	}
	if beforeResponse.Headers.ForeversafeRotationPending != nil {
		t.Fatalf("unexpected rotation header before removal: %v", *beforeResponse.Headers.ForeversafeRotationPending)
	}

	if err := store.AddCollaboratorContext(ctx, "owner", strictCommitVaultID, compartment, "11111111-1111-1111-1111-111111111111", true); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveCollaboratorContext(ctx, "owner", strictCommitVaultID, compartment, "11111111-1111-1111-1111-111111111111", true); err != nil {
		t.Fatal(err)
	}
	after, err := controller.GetObjectV1(ctx, vaultapi.GetObjectV1RequestObject{
		VaultId: strictCommitVaultID, ObjectId: itemID,
	})
	if err != nil {
		t.Fatal(err)
	}
	afterResponse, ok := after.(vaultapi.GetObjectV1200ApplicationvndForeversafeObjectResponse)
	if !ok {
		t.Fatalf("after response = %T", after)
	}
	if afterResponse.Headers.ForeversafeRotationPending == nil || *afterResponse.Headers.ForeversafeRotationPending != "true" {
		t.Fatalf("missing rotation header after removal: %+v", afterResponse.Headers)
	}
}

func TestStrictHTTPCompartmentChangeAuditMatrix(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	compartmentID := recordchain.FormatUUID(strictCommitCompartmentID())
	store.CreateCompartment(strictCommitVaultID, compartmentID)
	itemID, itemBody := strictCommitItem(t, 1)
	if _, err := store.PutObject("owner", "change-item", strictCommitVaultID, itemID, itemBody, 0, true); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	changePath := "/api/v1/vaults/" + strictCommitVaultID + "/compartments/" + compartmentID + "/changes"
	auditPath := "/api/v1/vaults/" + strictCommitVaultID + "/compartments/" + compartmentID + "/audit"

	tests := []struct {
		name        string
		path        string
		account     string
		status      int
		problemCode string
	}{
		{"unauthenticated change", changePath, "", http.StatusUnauthorized, "unauthenticated"},
		{"negative change cursor", changePath + "?after=-1", "owner", http.StatusBadRequest, "invalid_input"},
		{"negative change epoch", changePath + "?epoch=-1", "owner", http.StatusBadRequest, "invalid_input"},
		{"cursor beyond head", changePath + "?after=999&epoch=1", "owner", http.StatusBadRequest, "invalid_input"},
		{"unauthenticated audit", auditPath, "", http.StatusUnauthorized, "unauthenticated"},
		{"negative audit cursor", auditPath + "?after=-1", "owner", http.StatusBadRequest, "invalid_input"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.account != "" {
				req.Header.Set("X-Foreversafe-Account", tc.account)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			var problem struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || problem.Code != tc.problemCode {
				t.Fatalf("problem = %s, code = %q, err = %v", rec.Body.String(), problem.Code, err)
			}
		})
	}

	t.Run("restore epoch rejects stale cursor", func(t *testing.T) {
		page, err := store.ListChangesContext(context.Background(), "owner", strictCommitVaultID, compartmentID, 0, 100, nil)
		if err != nil {
			t.Fatal(err)
		}
		oldEpoch := page.RestoreEpoch
		if _, err := store.RestoreContext(context.Background(), "owner", strictCommitVaultID, compartmentID); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, changePath+"?epoch="+fmt.Sprintf("%d", oldEpoch), nil)
		req.Header.Set("X-Foreversafe-Account", "owner")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("stale restore epoch = %d %s", rec.Code, rec.Body.String())
		}
		var problem struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil || problem.Code != "epoch_changed" {
			t.Fatalf("stale epoch problem = %s, %v", rec.Body.String(), err)
		}

		req = httptest.NewRequest(http.MethodGet, changePath, nil)
		req.Header.Set("X-Foreversafe-Account", "owner")
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("fresh restore scan = %d %s", rec.Code, rec.Body.String())
		}
	})
}

func TestStrictCompartmentChanges(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	compartmentID := strictCommitCompartmentID()
	compartment := recordchain.FormatUUID(compartmentID)
	store.CreateCompartment(strictCommitVaultID, compartment)
	itemID, itemBody := strictCommitItem(t, 1)
	if _, err := store.PutObject("owner", "item", strictCommitVaultID, itemID, itemBody, 0, true); err != nil {
		t.Fatalf("put item: %v", err)
	}
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	after := int64(0)
	limit := 100
	response, err := controller.ListCompartmentChangesV1(ctx, vaultapi.ListCompartmentChangesV1RequestObject{
		VaultId: strictCommitVaultID, CompartmentId: compartment,
		Params: vaultapi.ListCompartmentChangesV1Params{After: (*vaultapi.ChangeCursor)(&after), Limit: (*vaultapi.ChangeLimit)(&limit)},
	})
	if err != nil {
		t.Fatal(err)
	}
	okResponse, ok := response.(vaultapi.ListCompartmentChangesV1200JSONResponse)
	if !ok || len(okResponse.Content) != 1 || okResponse.Content[0].ObjectId != vaultapi.ObjectId(itemID) {
		t.Fatalf("change response = %T %+v", response, response)
	}

	staleEpoch := int64(999)
	response, err = controller.ListCompartmentChangesV1(ctx, vaultapi.ListCompartmentChangesV1RequestObject{
		VaultId: strictCommitVaultID, CompartmentId: compartment,
		Params: vaultapi.ListCompartmentChangesV1Params{After: (*vaultapi.ChangeCursor)(&after), Epoch: (*vaultapi.ChangeEpoch)(&staleEpoch)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := response.(vaultapi.ListCompartmentChangesV1409ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("stale epoch response = %T, want 409", response)
	}
}

func TestStrictRelationshipAndAuditOperations(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	compartmentID := recordchain.FormatUUID(strictCommitCompartmentID())
	store.CreateCompartment(strictCommitVaultID, compartmentID)
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithStepUp(vaultapi.WithAccount(context.Background(), "owner"), true)
	accountID := uuid.MustParse("11111111-1111-1111-1111-111111111111")

	added, err := controller.AddCollaboratorV1(ctx, vaultapi.AddCollaboratorV1RequestObject{
		VaultId: strictCommitVaultID, CompartmentId: compartmentID, AccountId: accountID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := added.(vaultapi.AddCollaboratorV1204Response); !ok {
		t.Fatalf("add response = %T, want 204", added)
	}
	listed, err := controller.ListCollaboratorsV1(ctx, vaultapi.ListCollaboratorsV1RequestObject{
		VaultId: strictCommitVaultID, CompartmentId: compartmentID,
	})
	if err != nil {
		t.Fatal(err)
	}
	page, ok := listed.(vaultapi.ListCollaboratorsV1200JSONResponse)
	if !ok || page.Content == nil || len(page.Content) != 1 {
		t.Fatalf("list response = %T %+v", listed, listed)
	}
	audited, err := controller.ListCompartmentAuditV1(ctx, vaultapi.ListCompartmentAuditV1RequestObject{
		VaultId: strictCommitVaultID, CompartmentId: compartmentID,
		Params: vaultapi.ListCompartmentAuditV1Params{},
	})
	if err != nil {
		t.Fatal(err)
	}
	auditPage, ok := audited.(vaultapi.ListCompartmentAuditV1200JSONResponse)
	if !ok || len(auditPage.Content) != 1 || auditPage.Content[0].Type != vaultapi.AuditEntryTypeRelationshipAdded {
		t.Fatalf("audit response = %T %+v", audited, audited)
	}
	removed, err := controller.RemoveCollaboratorV1(ctx, vaultapi.RemoveCollaboratorV1RequestObject{
		VaultId: strictCommitVaultID, CompartmentId: compartmentID, AccountId: accountID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := removed.(vaultapi.RemoveCollaboratorV1204Response); !ok {
		t.Fatalf("remove response = %T, want 204", removed)
	}
}

func TestStrictCommitDeletesCompartment(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	compartmentID := strictCommitCompartmentID()
	objectID := "compartment." + recordchain.FormatUUID(compartmentID)
	header := &recordchain.Header{
		Format: recordchain.HeaderFormat, Version: recordchain.HeaderVersion,
		VaultID: bytes.Repeat([]byte{3}, 16), CompartmentID: compartmentID, PolicyGeneration: 1,
		OwnerWrap: recordchain.PrivateOwnerWrap{
			Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.LadderCiphertextSize),
		},
		Content: recordchain.Content{
			Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize),
		},
		Audit: []recordchain.HeaderEvent{{Type: recordchain.PrivateEventCreated, PolicyGeneration: 1}},
	}
	body, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject("owner", "initial-header", strictCommitVaultID, objectID, body, 0, true); err != nil {
		t.Fatalf("create header: %v", err)
	}

	ctx := vaultapi.WithAccount(context.Background(), "owner")
	response, err := vaultapi.NewController(store).CommitV1(ctx, vaultapi.CommitV1RequestObject{
		VaultId: strictCommitVaultID,
		Params:  vaultapi.CommitV1Params{IdempotencyKey: "delete"},
		Body: &vaultapi.CommitV1JSONRequestBody{Entries: []vaultapi.CommitEntry{{
			ObjectId: objectID, Operation: vaultapi.CommitEntryOperationDelete, ExpectedVersion: 1,
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := response.(vaultapi.CommitV1200JSONResponse); !ok {
		t.Fatalf("delete commit response = %T, want 200", response)
	}
	if _, err := store.GetObject("owner", strictCommitVaultID, objectID); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("deleted header read = %v, want not found", err)
	}
}

func TestCreateVaultRejectsMultipleEntriesWithoutCreatingVault(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	body := []byte(`{"root":true}`)
	response, err := vaultapi.NewController(store).CreateVaultV1(ctx, vaultapi.CreateVaultV1RequestObject{
		Params: vaultapi.CreateVaultV1Params{IdempotencyKey: "create"},
		Body: &vaultapi.CreateVaultV1JSONRequestBody{
			VaultId: "01010101010101010101010101010101",
			Entries: []vaultapi.CommitEntry{
				{Operation: vaultapi.CommitEntryOperationPut, ObjectId: "root", Body: &body},
				{Operation: vaultapi.CommitEntryOperationDelete, ObjectId: "compartment.missing", ExpectedVersion: 1},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := response.(vaultapi.CreateVaultV1400ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("unsafe create response = %T, want 400", response)
	}
	if _, _, err := store.GetVaultContext(ctx, "owner", "01010101010101010101010101010101"); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("rejected create left a vault: %v", err)
	}
}

func TestStrictAtomicRootAndHeaderVaultCreation(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	root := strictCreationRoot(t, strictCommitVaultID)
	compartmentID := strictCommitCompartmentID()
	header := &recordchain.Header{
		Format: recordchain.HeaderFormat, Version: recordchain.HeaderVersion,
		VaultID: bytes.Repeat([]byte{3}, 16), CompartmentID: compartmentID, PolicyGeneration: 1,
		OwnerWrap: recordchain.PrivateOwnerWrap{
			Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.LadderCiphertextSize),
		},
		Content: recordchain.Content{
			Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize),
		},
		Audit: []recordchain.HeaderEvent{{Type: recordchain.PrivateEventCreated, PolicyGeneration: 1}},
	}
	headerBody, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	objectID := "compartment." + recordchain.FormatUUID(compartmentID)
	response, err := controller.CreateVaultV1(ctx, vaultapi.CreateVaultV1RequestObject{
		Params: vaultapi.CreateVaultV1Params{IdempotencyKey: "create-root-header"},
		Body: &vaultapi.CreateVaultV1JSONRequestBody{
			VaultId: strictCommitVaultID,
			Entries: []vaultapi.CommitEntry{
				{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root},
				{ObjectId: objectID, Operation: vaultapi.CommitEntryOperationPut, Body: &headerBody},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	created, ok := response.(vaultapi.CreateVaultV1201JSONResponse)
	if !ok || len(created.Entries) != 2 {
		t.Fatalf("root+header create = %T %+v", response, response)
	}
	if _, _, err := store.GetVaultContext(ctx, "owner", strictCommitVaultID); err != nil {
		t.Fatalf("created vault: %v", err)
	}
	if _, err := store.GetObject("owner", strictCommitVaultID, objectID); err != nil {
		t.Fatalf("created header: %v", err)
	}
}

func TestStrictAtomicRootVaultCreation(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	root := strictCreationRoot(t, strictCommitVaultID)
	pending := true
	request := vaultapi.CreateVaultV1RequestObject{
		Params: vaultapi.CreateVaultV1Params{IdempotencyKey: "create"},
		Body: &vaultapi.CreateVaultV1JSONRequestBody{VaultId: strictCommitVaultID, Pending: &pending,
			Entries: []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root}}},
	}
	for range 2 {
		response, err := controller.CreateVaultV1(ctx, request)
		created, ok := response.(vaultapi.CreateVaultV1201JSONResponse)
		if err != nil || !ok || len(created.Entries) != 1 || created.Entries[0].Version != 1 {
			t.Fatalf("create or replay = %+v, %v", response, err)
		}
	}
	pending = false
	response, err := controller.CreateVaultV1(ctx, request)
	if _, ok := response.(vaultapi.CreateVaultV1422ApplicationProblemPlusJSONResponse); err != nil || !ok {
		t.Fatalf("changed request = %T, %v", response, err)
	}
	info, objects, err := store.GetVaultContext(ctx, "owner", strictCommitVaultID)
	if err != nil || !info.Pending || len(objects) != 1 || objects[0].Version != 1 {
		t.Fatalf("vault after replay = %+v, %+v, %v", info, objects, err)
	}
}

func TestStrictCreateVaultRejectsInvalidInitialEntries(t *testing.T) {
	t.Parallel()
	body := []byte(`{"root":true}`)
	for _, tc := range []struct {
		name    string
		entries []vaultapi.CommitEntry
	}{
		{"missing root", nil},
		{"delete", []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationDelete}}},
		{"missing body", []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut}}},
		{"nonzero version", []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &body}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := hosted.NewStore()
			ctx := vaultapi.WithAccount(context.Background(), "owner")
			response, err := vaultapi.NewController(store).CreateVaultV1(ctx, vaultapi.CreateVaultV1RequestObject{
				Params: vaultapi.CreateVaultV1Params{IdempotencyKey: "create"},
				Body:   &vaultapi.CreateVaultV1JSONRequestBody{VaultId: "01010101010101010101010101010101", Entries: tc.entries},
			})
			if _, ok := response.(vaultapi.CreateVaultV1400ApplicationProblemPlusJSONResponse); err != nil || !ok {
				t.Fatalf("invalid create response = %T, %v", response, err)
			}
			if _, _, err := store.GetVaultContext(ctx, "owner", "01010101010101010101010101010101"); !errors.Is(err, hosted.ErrNotFound) {
				t.Fatalf("invalid request left vault: %v", err)
			}
		})
	}
}

func TestStrictCreateVaultTooLargeLeavesNoVault(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	root := make([]byte, (8<<20)+1)
	request := vaultapi.CreateVaultV1RequestObject{
		Params: vaultapi.CreateVaultV1Params{IdempotencyKey: "create"},
		Body: &vaultapi.CreateVaultV1JSONRequestBody{VaultId: strictCommitVaultID, Entries: []vaultapi.CommitEntry{{
			ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root,
		}}},
	}
	response, err := controller.CreateVaultV1(ctx, request)
	if _, ok := response.(vaultapi.CreateVaultV1413ApplicationProblemPlusJSONResponse); err != nil || !ok {
		t.Fatalf("oversized creation = %T, %v", response, err)
	}
	if _, _, err := store.GetVaultContext(ctx, "owner", strictCommitVaultID); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("oversized creation left vault: %v", err)
	}
	root = strictCreationRoot(t, strictCommitVaultID)
	response, err = controller.CreateVaultV1(ctx, request)
	if _, ok := response.(vaultapi.CreateVaultV1201JSONResponse); err != nil || !ok {
		t.Fatalf("retry after oversized creation = %T, %v", response, err)
	}
}

func TestStrictPostgresAtomicVaultCreationHTTP(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv("FOREVERSAFE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	ctx := context.Background()
	if err := admin.PingContext(ctx); err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	schema := fmt.Sprintf("hosted_create_controller_%d", os.Getpid())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	}()
	db, err := sql.Open("pgx", dsn+" search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := hosted.OpenPostgres(dsn + " search_path=" + schema)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	post := func(key string, request vaultapi.CreateVaultRequest) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/vaults", bytes.NewReader(body))
		req.Header.Set("X-Foreversafe-Account", "owner")
		req.Header.Set("Idempotency-Key", key)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	root, pending := strictCreationRoot(t, strictCommitVaultID), true
	request := vaultapi.CreateVaultRequest{VaultId: strictCommitVaultID, Pending: &pending,
		Entries: []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root}}}
	first := post("create", request)
	replay := post("create", request)
	if first.Code != http.StatusCreated || replay.Code != http.StatusCreated || first.Body.String() != replay.Body.String() {
		t.Fatalf("create/replay = %d %s / %d %s", first.Code, first.Body.String(), replay.Code, replay.Body.String())
	}
	pending = false
	if rec := post("create", request); rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), `"idempotency_mismatch"`) {
		t.Fatalf("changed replay = %d, %s", rec.Code, rec.Body.String())
	}
	if rec := post("different-key", request); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"version_conflict"`) {
		t.Fatalf("duplicate vault = %d, %s", rec.Code, rec.Body.String())
	}
	info, objects, err := store.GetVaultContext(ctx, "owner", strictCommitVaultID)
	if err != nil || !info.Pending || info.StorageBytes != int64(len(root)) || len(objects) != 1 || objects[0].Version != 1 {
		t.Fatalf("created vault = %+v, %+v, %v", info, objects, err)
	}
	if _, err := db.ExecContext(ctx, `
		CREATE FUNCTION reject_create_root() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'injected create failure'; END $$;
		CREATE TRIGGER reject_create_root BEFORE INSERT ON hosted_object_versions
		FOR EACH ROW EXECUTE FUNCTION reject_create_root()`); err != nil {
		t.Fatal(err)
	}
	request.VaultId = "04040404040404040404040404040404"
	root = strictCreationRoot(t, request.VaultId)
	if rec := post("retry-after-failure", request); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("injected failure = %d, %s", rec.Code, rec.Body.String())
	}
	if _, _, err := store.GetVaultContext(ctx, "owner", request.VaultId); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("failed creation left a vault: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER reject_create_root ON hosted_object_versions`); err != nil {
		t.Fatal(err)
	}
	if rec := post("retry-after-failure", request); rec.Code != http.StatusCreated {
		t.Fatalf("retry after failure = %d, %s", rec.Code, rec.Body.String())
	}
}

func TestStrictHTTPCreateRootVaultIDMismatch(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	body := strictCreationRoot(t, "04040404040404040404040404040404")
	payload, err := json.Marshal(vaultapi.CreateVaultRequest{VaultId: strictCommitVaultID,
		Entries: []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &body}}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults", bytes.NewReader(payload))
	request.Header.Set("X-Foreversafe-Account", "owner")
	request.Header.Set("Idempotency-Key", "mismatch")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"vault_id_mismatch"`) {
		t.Fatalf("mismatch response = %d, %s", response.Code, response.Body.String())
	}
	if _, _, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("mismatched root left a vault: %v", err)
	}
}

func TestStrictHTTPCreateEncodedSizeLimit(t *testing.T) {
	t.Parallel()
	const limit = 32 << 20
	root := strictCreationRoot(t, strictCommitVaultID)
	payload, err := json.Marshal(vaultapi.CreateVaultRequest{VaultId: strictCommitVaultID,
		Entries: []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name        string
		size        int
		knownLength bool
		wantStatus  int
	}{
		{"exact known length", limit, true, http.StatusCreated},
		{"exact unknown length", limit, false, http.StatusCreated},
		{"over known length", limit + 1, true, http.StatusRequestEntityTooLarge},
		{"over unknown length", limit + 1, false, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := hosted.NewStore()
			mux := http.NewServeMux()
			vaultapi.InjectHandler(mux, vaultapi.NewController(store))
			body := io.MultiReader(bytes.NewReader(payload), io.LimitReader(spaceReader{}, int64(tt.size-len(payload))))
			request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults", body)
			if tt.knownLength {
				request.ContentLength = int64(tt.size)
			} else {
				request.ContentLength = -1
			}
			request.Header.Set("X-Foreversafe-Account", "owner")
			request.Header.Set("Idempotency-Key", "boundary")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			if response.Code != tt.wantStatus {
				t.Fatalf("response = %d, %s", response.Code, response.Body.String())
			}
			if tt.wantStatus == http.StatusCreated {
				return
			}
			var problem struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil ||
				problem.Code != "too_large" || response.Header().Get("Content-Type") != "application/problem+json" {
				t.Fatalf("problem = %+v, %v", problem, err)
			}
			if _, _, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID); !errors.Is(err, hosted.ErrNotFound) {
				t.Fatalf("oversized request left a vault: %v", err)
			}
			retry := httptest.NewRequest(http.MethodPost, "/api/v1/vaults", bytes.NewReader(payload))
			retry.Header = request.Header.Clone()
			response = httptest.NewRecorder()
			mux.ServeHTTP(response, retry)
			if response.Code != http.StatusCreated {
				t.Fatalf("retry = %d, %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestStrictHTTPCreateBodyReadFailureDoesNotWrite(t *testing.T) {
	t.Parallel()
	root := strictCreationRoot(t, strictCommitVaultID)
	payload, err := json.Marshal(vaultapi.CreateVaultRequest{VaultId: strictCommitVaultID,
		Entries: []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root}}})
	if err != nil {
		t.Fatal(err)
	}
	store := hosted.NewStore()
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	body := io.MultiReader(bytes.NewReader(payload), iotest.ErrReader(errors.New("body read failed")))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults", body)
	request.Header.Set("X-Foreversafe-Account", "owner")
	request.Header.Set("Idempotency-Key", "read-failure")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"invalid_input"`) {
		t.Fatalf("read failure = %d, %s", response.Code, response.Body.String())
	}
	if _, _, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("read failure left a vault: %v", err)
	}
	retry := httptest.NewRequest(http.MethodPost, "/api/v1/vaults", bytes.NewReader(payload))
	retry.Header = request.Header.Clone()
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, retry)
	if response.Code != http.StatusCreated {
		t.Fatalf("retry = %d, %s", response.Code, response.Body.String())
	}
}

func TestStrictHTTPMultiObjectCommit(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	itemID, itemBody := strictCommitItem(t, 1)
	root := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	payload, err := json.Marshal(vaultapi.CommitRequest{Entries: []vaultapi.CommitEntry{
		{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root},
		{ObjectId: itemID, Operation: vaultapi.CommitEntryOperationPut, Body: &itemBody},
	}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	for range 2 {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits", bytes.NewReader(payload))
		request.Header.Set("X-Foreversafe-Account", "owner")
		request.Header.Set("Idempotency-Key", "http-commit")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("commit HTTP response = %d, %s", response.Code, response.Body.String())
		}
	}
	mismatch := httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits",
		strings.NewReader(`{"entries":[{"objectId":"root","operation":"put","expectedVersion":0,"body":"eyJmb3JtYXQiOiJmb3JldmVyc2FmZS12YXVsdCIsInZlcnNpb24iOjMsImNyZWF0ZWQiOjAsInZhdWx0X2lkIjoiQXdNREF3TURBd01EQXdNREF3TURBdyIsInYiOjF9"}]}`))
	mismatch.Header.Set("X-Foreversafe-Account", "owner")
	mismatch.Header.Set("Idempotency-Key", "http-commit")
	mismatch.Header.Set("Content-Type", "application/json")
	mismatchResponse := httptest.NewRecorder()
	mux.ServeHTTP(mismatchResponse, mismatch)
	if mismatchResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(mismatchResponse.Body.String(), "idempotency_mismatch") {
		t.Fatalf("changed replay response = %d, %s", mismatchResponse.Code, mismatchResponse.Body.String())
	}
	object, err := store.GetObject("owner", strictCommitVaultID, "root")
	if err != nil || object.Version != 1 || string(object.Body) != strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`) {
		t.Fatalf("root after HTTP commit = %+v, %v", object, err)
	}
	item, err := store.GetObject("owner", strictCommitVaultID, itemID)
	if err != nil || item.Version != 1 || !bytes.Equal(item.Body, itemBody) {
		t.Fatalf("item after HTTP commit = %+v, %v", item, err)
	}
}

func TestStrictHTTPMemoryItemLimit(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	_, itemBody := strictCommitItem(t, 1)
	var event recordchain.ItemEvent
	if err := json.Unmarshal(itemBody, &event); err != nil {
		t.Fatal(err)
	}
	event.ItemID = make([]byte, 16)
	event.Kind = recordchain.KindTombstone
	event.Nonce, event.Ciphertext = nil, nil
	hash := recordchain.ItemBodyHash(nil, nil)
	event.BodySHA256 = hash[:]
	for i := 1; i <= 9999; i++ {
		binary.BigEndian.PutUint64(event.ItemID[8:], uint64(i))
		body, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.PutObject("owner", fmt.Sprintf("seed-%d", i), strictCommitVaultID, event.ObjectID(), body, 0, true); err != nil {
			t.Fatalf("seed item %d: %v", i, err)
		}
	}
	initial := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	if _, err := store.PutObject("owner", "initial-root", strictCommitVaultID, "root", initial, 0, true); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	itemID, body := strictCommitItem(t, 0xfe)
	put := func(id, key string, data []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/"+strictCommitVaultID+"/objects/"+id, bytes.NewReader(data))
		req.Header.Set("X-Foreversafe-Account", "owner")
		req.Header.Set("Idempotency-Key", key)
		req.Header.Set("If-None-Match", "*")
		req.Header.Set("Content-Type", "application/vnd.foreversafe.object")
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, req)
		return response
	}
	for range 2 {
		if response := put(itemID, "http-last", body); response.Code != http.StatusCreated {
			t.Fatalf("10,000th item or replay = %d, %s", response.Code, response.Body.String())
		}
	}
	checkProblem := func(response *httptest.ResponseRecorder, want string, wantCurrentVersion bool) {
		t.Helper()
		var problem struct {
			Code           string `json:"code"`
			CurrentVersion *int   `json:"currentVersion"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusConflict || problem.Code != want ||
			response.Header().Get("Content-Type") != "application/problem+json" {
			t.Fatalf("problem = %d %s, want %s", response.Code, response.Body.String(), want)
		}
		if wantCurrentVersion && (problem.CurrentVersion == nil || *problem.CurrentVersion != 1) {
			t.Fatalf("duplicate current version = %v", problem.CurrentVersion)
		}
	}
	before, _, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID)
	if err != nil {
		t.Fatal(err)
	}
	checkProblem(put(itemID, "http-duplicate", body), "version_conflict", true)
	overID, overBody := strictCommitItem(t, 0xff)
	checkProblem(put(overID, "http-over", overBody), "limit_reached", false)
	next := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))
	commit := func(key, id string, item []byte) *httptest.ResponseRecorder {
		t.Helper()
		payload, err := json.Marshal(vaultapi.CommitRequest{Entries: []vaultapi.CommitEntry{
			{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &next},
			{ObjectId: id, Operation: vaultapi.CommitEntryOperationPut, Body: &item},
		}})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits", bytes.NewReader(payload))
		request.Header.Set("X-Foreversafe-Account", "owner")
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		return response
	}
	checkProblem(commit("http-batch-duplicate", itemID, body), "version_conflict", false)
	checkProblem(commit("http-batch", overID, overBody), "limit_reached", false)
	root, err := store.GetObject("owner", strictCommitVaultID, "root")
	if err != nil || root.Version != 1 || !bytes.Equal(root.Body, initial) {
		t.Fatalf("root after rejected requests = %+v, %v", root, err)
	}
	versions, _, err := store.ListObjectVersionsContext(context.Background(), "owner", strictCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 1 {
		t.Fatalf("root versions after rejected requests = %+v, %v", versions, err)
	}
	after, _, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID)
	if err != nil || after.StorageBytes != before.StorageBytes {
		t.Fatalf("storage after rejected requests = %d, %v", after.StorageBytes, err)
	}
	if _, err := store.GetObject("owner", strictCommitVaultID, overID); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("over-limit item = %v", err)
	}
	for i, key := range []string{"http-duplicate", "http-over", "http-batch-duplicate", "http-batch"} {
		if _, err := store.PutObject("owner", key, strictCommitVaultID, "root", next, uint64(i+1), false); err != nil {
			t.Fatalf("reuse rejected key %s = %v", key, err)
		}
	}
}

type spaceReader struct{}

func (spaceReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func TestStrictHTTPCommitEncodedSizeLimit(t *testing.T) {
	t.Parallel()

	const limit = 32 << 20
	payload := strictCommitRootPayload(t)
	tests := []struct {
		name        string
		size        int
		knownLength bool
		wantStatus  int
	}{
		{name: "exact limit with known length", size: limit, knownLength: true, wantStatus: http.StatusOK},
		{name: "exact limit with unknown length", size: limit, wantStatus: http.StatusOK},
		{name: "one byte over with known length", size: limit + 1, knownLength: true, wantStatus: http.StatusRequestEntityTooLarge},
		{name: "one byte over with unknown length", size: limit + 1, wantStatus: http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := hosted.NewStore()
			store.CreateVault(strictCommitVaultID, "owner")
			mux := http.NewServeMux()
			vaultapi.InjectHandler(mux, vaultapi.NewController(store))

			body := io.MultiReader(strings.NewReader(payload), io.LimitReader(spaceReader{}, int64(tt.size-len(payload))))
			request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits", body)
			if tt.knownLength {
				request.ContentLength = int64(tt.size)
			} else {
				request.ContentLength = -1
			}
			request.Header.Set("X-Foreversafe-Account", "owner")
			request.Header.Set("Idempotency-Key", "boundary")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			if response.Code != tt.wantStatus {
				t.Fatalf("commit response = %d, %s", response.Code, response.Body.String())
			}
			if tt.wantStatus == http.StatusOK {
				return
			}
			var problem struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			if problem.Code != "too_large" || response.Header().Get("Content-Type") != "application/problem+json" {
				t.Fatalf("oversized response = %s, %s", response.Header().Get("Content-Type"), response.Body.String())
			}
			info, objects, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID)
			if err != nil || info.StorageBytes != 0 || len(objects) != 0 {
				t.Fatalf("oversized commit changed vault: %+v, %+v, %v", info, objects, err)
			}
			retry := httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits", strings.NewReader(payload))
			retry.Header = request.Header.Clone()
			retryResponse := httptest.NewRecorder()
			mux.ServeHTTP(retryResponse, retry)
			if retryResponse.Code != http.StatusOK {
				t.Fatalf("retry after rejection = %d, %s", retryResponse.Code, retryResponse.Body.String())
			}
		})
	}
}

func TestStrictHTTPCommitBodyReadFailureDoesNotWrite(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	payload := strictCommitRootPayload(t)
	body := io.MultiReader(strings.NewReader(payload), iotest.ErrReader(errors.New("body read failed")))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits", body)
	request.Header.Set("X-Foreversafe-Account", "owner")
	request.Header.Set("Idempotency-Key", "read-failure")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("body read failure = %d, %s", response.Code, response.Body.String())
	}
	info, objects, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID)
	if err != nil || info.StorageBytes != 0 || len(objects) != 0 {
		t.Fatalf("failed body read changed vault: %+v, %+v, %v", info, objects, err)
	}
	retry := httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits", strings.NewReader(payload))
	retry.Header = request.Header.Clone()
	retryResponse := httptest.NewRecorder()
	mux.ServeHTTP(retryResponse, retry)
	if retryResponse.Code != http.StatusOK {
		t.Fatalf("retry after read failure = %d, %s", retryResponse.Code, retryResponse.Body.String())
	}
}

func TestHTTPObjectPutBodyLimits(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		strict      bool
		kind        string
		knownLength bool
	}{
		{name: "strict root", strict: true, kind: "root", knownLength: true},
		{name: "strict header", strict: true, kind: "header"},
		{name: "strict item", strict: true, kind: "item"},
		{name: "legacy root", kind: "root"},
		{name: "legacy header", kind: "header", knownLength: true},
		{name: "legacy item", kind: "item", knownLength: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := hosted.NewStore()
			store.CreateVault(strictCommitVaultID, "owner")
			var handler http.Handler = hosted.NewHTTPServer(store)
			if tt.strict {
				mux := http.NewServeMux()
				vaultapi.InjectHandler(mux, vaultapi.NewController(store))
				handler = mux
			}
			objectID, body, limit := "root", []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`)), 8<<20
			switch tt.kind {
			case "header":
				compartmentID := strictCommitCompartmentID()
				objectID = "compartment." + recordchain.FormatUUID(compartmentID)
				header := &recordchain.Header{
					Format: recordchain.HeaderFormat, Version: recordchain.HeaderVersion,
					VaultID: bytes.Repeat([]byte{3}, 16), CompartmentID: compartmentID, PolicyGeneration: 1,
					OwnerWrap: recordchain.PrivateOwnerWrap{
						Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.LadderCiphertextSize),
					},
					Content: recordchain.Content{
						Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize),
					},
					Audit: []recordchain.HeaderEvent{{Type: recordchain.PrivateEventCreated, PolicyGeneration: 1}},
				}
				var err error
				body, err = json.Marshal(header)
				if err != nil {
					t.Fatal(err)
				}
			case "item":
				objectID, body = strictCommitItem(t, 1)
				limit = 3 << 20
			}
			send := func(size int, known bool) *httptest.ResponseRecorder {
				t.Helper()
				reader := io.MultiReader(bytes.NewReader(body), io.LimitReader(spaceReader{}, int64(size-len(body))))
				request := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/"+strictCommitVaultID+"/objects/"+objectID, reader)
				if known {
					request.ContentLength = int64(size)
				} else {
					request.ContentLength = -1
				}
				request.Header.Set("X-Foreversafe-Account", "owner")
				request.Header.Set("Idempotency-Key", "body-limit")
				request.Header.Set("If-None-Match", "*")
				request.Header.Set("Content-Type", "application/vnd.foreversafe.object")
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				return response
			}
			response := send(limit+1, tt.knownLength)
			var problem struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusRequestEntityTooLarge || problem.Code != "too_large" ||
				response.Header().Get("Content-Type") != "application/problem+json" {
				t.Fatalf("oversized put = %d, %s", response.Code, response.Body.String())
			}
			info, objects, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID)
			if err != nil || info.StorageBytes != 0 || len(objects) != 0 {
				t.Fatalf("oversized put changed vault: %+v, %+v, %v", info, objects, err)
			}
			response = send(limit, !tt.knownLength)
			if response.Code != http.StatusCreated {
				t.Fatalf("boundary put after rejection = %d, %s", response.Code, response.Body.String())
			}
			object, err := store.GetObject("owner", strictCommitVaultID, objectID)
			if err != nil || object.Version != 1 || len(object.Body) != limit ||
				!bytes.Equal(object.Body[:len(body)], body) ||
				bytes.Count(object.Body[len(body):], []byte(" ")) != limit-len(body) {
				t.Fatalf("boundary object not stored intact: version=%d size=%d err=%v", object.Version, len(object.Body), err)
			}
		})
	}
}

func TestHTTPObjectPutReadFailureDoesNotWrite(t *testing.T) {
	t.Parallel()

	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%t", strict), func(t *testing.T) {
			t.Parallel()
			store := hosted.NewStore()
			store.CreateVault(strictCommitVaultID, "owner")
			var handler http.Handler = hosted.NewHTTPServer(store)
			if strict {
				mux := http.NewServeMux()
				vaultapi.InjectHandler(mux, vaultapi.NewController(store))
				handler = mux
			}
			send := func(body io.Reader) *httptest.ResponseRecorder {
				t.Helper()
				request := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/"+strictCommitVaultID+"/objects/root", body)
				request.Header.Set("X-Foreversafe-Account", "owner")
				request.Header.Set("Idempotency-Key", "read-failure")
				request.Header.Set("If-None-Match", "*")
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				return response
			}
			body := strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`)
			response := send(io.MultiReader(strings.NewReader(body), iotest.ErrReader(errors.New("body read failed"))))
			if response.Code != http.StatusBadRequest {
				t.Fatalf("read failure = %d, %s", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "body read failed") {
				t.Fatalf("read failure leaked internal error: %s", response.Body.String())
			}
			if _, err := store.GetObject("owner", strictCommitVaultID, "root"); !errors.Is(err, hosted.ErrNotFound) {
				t.Fatalf("read failure stored object: %v", err)
			}
			if response := send(strings.NewReader(body)); response.Code != http.StatusCreated {
				t.Fatalf("retry after read failure = %d, %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestDirectControllerObjectPutRejectsOversize(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	controller := vaultapi.NewController(store)
	create := vaultapi.PutObjectV1ParamsIfNoneMatchAsterisk
	request := vaultapi.PutObjectV1RequestObject{
		VaultId: strictCommitVaultID, ObjectId: "root",
		Params: vaultapi.PutObjectV1Params{IdempotencyKey: "direct-limit", IfNoneMatch: &create},
		Body:   io.LimitReader(spaceReader{}, (8<<20)+1),
	}
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	response, err := controller.PutObjectV1(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := response.(vaultapi.PutObjectV1413ApplicationProblemPlusJSONResponse); !ok {
		t.Fatalf("oversized direct put = %T", response)
	}
	request.Body = strings.NewReader(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	response, err = controller.PutObjectV1(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := response.(vaultapi.PutObjectV1201JSONResponse); !ok {
		t.Fatalf("retry after oversized direct put = %T", response)
	}
}

func TestStrictHTTPRejectsMismatchedVaultID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		commit bool
		header bool
	}{
		{name: "item put"},
		{name: "header put", header: true},
		{name: "multi-object commit", commit: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := hosted.NewStore()
			store.CreateVault(strictCommitVaultID, "owner")
			initial := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
			if _, err := store.PutObject("owner", "initial", strictCommitVaultID, "root", initial, 0, true); err != nil {
				t.Fatal(err)
			}
			itemID, body := strictCommitItem(t, 1)
			var event recordchain.ItemEvent
			if err := json.Unmarshal(body, &event); err != nil {
				t.Fatal(err)
			}
			event.VaultID[0] ^= 1
			mismatched, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			if tt.header {
				compartmentID := strictCommitCompartmentID()
				itemID = "compartment." + recordchain.FormatUUID(compartmentID)
				header := &recordchain.Header{
					Format: recordchain.HeaderFormat, Version: recordchain.HeaderVersion,
					VaultID: bytes.Repeat([]byte{4}, 16), CompartmentID: compartmentID, PolicyGeneration: 1,
					OwnerWrap: recordchain.PrivateOwnerWrap{
						Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.LadderCiphertextSize),
					},
					Content: recordchain.Content{
						Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize),
					},
					Audit: []recordchain.HeaderEvent{{Type: recordchain.PrivateEventCreated, PolicyGeneration: 1}},
				}
				mismatched, err = json.Marshal(header)
				if err != nil {
					t.Fatal(err)
				}
			}
			mux := http.NewServeMux()
			vaultapi.InjectHandler(mux, vaultapi.NewController(store))
			var request *http.Request
			if tt.commit {
				next := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))
				payload, err := json.Marshal(vaultapi.CommitRequest{Entries: []vaultapi.CommitEntry{
					{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &next},
					{ObjectId: itemID, Operation: vaultapi.CommitEntryOperationPut, Body: &mismatched},
				}})
				if err != nil {
					t.Fatal(err)
				}
				request = httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits", bytes.NewReader(payload))
				request.Header.Set("Content-Type", "application/json")
			} else {
				request = httptest.NewRequest(http.MethodPut, "/api/v1/vaults/"+strictCommitVaultID+"/objects/"+itemID, bytes.NewReader(mismatched))
				request.Header.Set("Content-Type", "application/vnd.foreversafe.object")
				request.Header.Set("If-None-Match", "*")
			}
			request.Header.Set("X-Foreversafe-Account", "owner")
			request.Header.Set("Idempotency-Key", "mismatched")
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			var problem struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusUnprocessableEntity || problem.Code != "vault_id_mismatch" ||
				response.Header().Get("Content-Type") != "application/problem+json" {
				t.Fatalf("mismatch response = %d, %s", response.Code, response.Body.String())
			}
			root, err := store.GetObject("owner", strictCommitVaultID, "root")
			if err != nil || root.Version != 1 || !bytes.Equal(root.Body, initial) {
				t.Fatalf("root after mismatch = %+v, %v", root, err)
			}
			if _, err := store.GetObject("owner", strictCommitVaultID, itemID); !errors.Is(err, hosted.ErrNotFound) {
				t.Fatalf("item after mismatch = %v", err)
			}
		})
	}
}

func TestHTTPRootWriteBinding(t *testing.T) {
	t.Parallel()
	for _, route := range []string{"strict-put", "legacy-put", "commit"} {
		for _, invalid := range []struct {
			name string
			body []byte
			code string
		}{
			{"mismatch", strictCreationRoot(t, "04040404040404040404040404040404"), "vault_id_mismatch"},
			{"missing-id", []byte(`{"v":1}`), "invalid_object"},
			{"unsupported-version", bytes.Replace(strictCreationRoot(t, strictCommitVaultID), []byte(`"version":3`), []byte(`"version":4`), 1), "unsupported_version"},
			{"negative-created", bytes.Replace(strictCreationRoot(t, strictCommitVaultID), []byte(`"created":0`), []byte(`"created":-1`), 1), "invalid_object"},
			{"invalid-owner", bytes.Replace(strictCreationRoot(t, strictCommitVaultID), []byte(`"kem_public":"`), []byte(`"kem_public":"!`), 1), "invalid_object"},
			{"invalid-recovery", bytes.Replace(strictCreationRoot(t, strictCommitVaultID), []byte(`"share_set":1`), []byte(`"share_set":0`), 1), "invalid_object"},
			{"invalid-content", strictInvalidRootContent(strictCreationRoot(t, strictCommitVaultID)), "invalid_object"},
			{"invalid-audit", strictInvalidRootAudit(strictCreationRoot(t, strictCommitVaultID)), "invalid_object"},
			{"invalid-audit-payload", strictInvalidRootAuditPayload(strictCreationRoot(t, strictCommitVaultID)), "invalid_object"},
			{"invalid-audit-link", strictInvalidRootAuditLink(strictCreationRoot(t, strictCommitVaultID)), "invalid_object"},
			{"invalid-signature", testfixture.CorruptRootSignature(t, strictCreationRoot(t, strictCommitVaultID)), "unauthorised_signer"},
			{"content-hash", testfixture.CorruptRootContent(t, strictCreationRoot(t, strictCommitVaultID)), "body_hash_mismatch"},
			{"policy-mismatch", testfixture.RootRecoveryMismatch(t, strictCreationRoot(t, strictCommitVaultID)), "invalid_object"},
		} {
			t.Run(route+"/"+invalid.name, func(t *testing.T) {
				t.Parallel()
				store := hosted.NewStore()
				store.CreateVault(strictCommitVaultID, "owner")
				good := strictCreationRoot(t, strictCommitVaultID)
				if _, err := store.PutObject("owner", "initial", strictCommitVaultID, "root", good, 0, true); err != nil {
					t.Fatal(err)
				}
				var handler http.Handler = hosted.NewHTTPServer(store)
				if route != "legacy-put" {
					mux := http.NewServeMux()
					vaultapi.InjectHandler(mux, vaultapi.NewController(store))
					handler = mux
				}
				itemID, item := strictCommitItem(t, 11)
				send := func(root []byte) *httptest.ResponseRecorder {
					t.Helper()
					method, path, body := http.MethodPut, "/api/v1/vaults/"+strictCommitVaultID+"/objects/root", root
					if route == "commit" {
						method, path = http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits"
						var err error
						body, err = json.Marshal(vaultapi.CommitRequest{Entries: []vaultapi.CommitEntry{
							{ObjectId: itemID, Operation: vaultapi.CommitEntryOperationPut, Body: &item},
							{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &root},
						}})
						if err != nil {
							t.Fatal(err)
						}
					}
					request := httptest.NewRequest(method, path, bytes.NewReader(body))
					request.Header.Set("X-Foreversafe-Account", "owner")
					request.Header.Set("Idempotency-Key", "root-binding")
					if route == "commit" {
						request.Header.Set("Content-Type", "application/json")
					} else {
						request.Header.Set("If-Match", `"1"`)
						request.Header.Set("Content-Type", "application/vnd.foreversafe.object")
					}
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					return response
				}
				response := send(invalid.body)
				var problem struct {
					Code string `json:"code"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil ||
					response.Code != http.StatusUnprocessableEntity || problem.Code != invalid.code ||
					response.Header().Get("Content-Type") != "application/problem+json" {
					t.Fatalf("rejected write = %d, %s, %v", response.Code, response.Body.String(), err)
				}
				root, err := store.GetObject("owner", strictCommitVaultID, "root")
				if err != nil || root.Version != 1 || !bytes.Equal(root.Body, good) {
					t.Fatalf("root after rejection = %+v, %v", root, err)
				}
				if _, err := store.GetObject("owner", strictCommitVaultID, itemID); !errors.Is(err, hosted.ErrNotFound) {
					t.Fatalf("item after rejection = %v", err)
				}
				if response := send(good); response.Code != http.StatusOK {
					t.Fatalf("valid retry = %d, %s", response.Code, response.Body.String())
				}
			})
		}
	}
}

func strictAppendRootEvent(t *testing.T, body []byte, eventType string) []byte {
	t.Helper()
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatal(err)
	}
	var audit []recordchain.Event
	if err := json.Unmarshal(root["audit"], &audit); err != nil || len(audit) == 0 {
		t.Fatalf("audit fixture: %v", err)
	}
	var id enc.VaultID
	for i := range id {
		id[i] = 3
	}
	prev := audit[len(audit)-1].Hash(id)
	event := recordchain.Event{Seq: uint64(len(audit)), Type: eventType, Prev: prev[:],
		ContentSHA256: bytes.Clone(audit[len(audit)-1].ContentSHA256)}
	if eventType == recordchain.EventOwnerReplaced {
		event.Payload = enc.Enc(testfixture.SigningPublic(),
			make([]byte, recordchain.RootKEMPublicSize), make([]byte, recordchain.HashSize))
	}
	testfixture.SignRootEvent(t, id, &event)
	audit = append(audit, event)
	var err error
	root["audit"], err = json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestHTTPRootWriteTransitions(t *testing.T) {
	t.Parallel()
	for _, route := range []string{"strict-put", "legacy-put", "commit"} {
		t.Run(route, func(t *testing.T) {
			t.Parallel()
			store := hosted.NewStore()
			store.CreateVault(strictCommitVaultID, "owner")
			initial := strictCreationRoot(t, strictCommitVaultID)
			if _, err := store.PutObject("owner", "initial", strictCommitVaultID, "root", initial, 0, true); err != nil {
				t.Fatal(err)
			}
			var handler http.Handler = hosted.NewHTTPServer(store)
			if route != "legacy-put" {
				mux := http.NewServeMux()
				vaultapi.InjectHandler(mux, vaultapi.NewController(store))
				handler = mux
			}
			itemID, item := strictCommitItem(t, 11)
			send := func(root []byte) *httptest.ResponseRecorder {
				t.Helper()
				method, path, body := http.MethodPut, "/api/v1/vaults/"+strictCommitVaultID+"/objects/root", root
				if route == "commit" {
					method, path = http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits"
					var err error
					body, err = json.Marshal(vaultapi.CommitRequest{Entries: []vaultapi.CommitEntry{
						{ObjectId: itemID, Operation: vaultapi.CommitEntryOperationPut, Body: &item},
						{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &root},
					}})
					if err != nil {
						t.Fatal(err)
					}
				}
				request := httptest.NewRequest(method, path, bytes.NewReader(body))
				request.Header.Set("X-Foreversafe-Account", "owner")
				request.Header.Set("Idempotency-Key", "root-transition")
				if route == "commit" {
					request.Header.Set("Content-Type", "application/json")
				} else {
					request.Header.Set("If-Match", `"1"`)
					request.Header.Set("Content-Type", "application/vnd.foreversafe.object")
				}
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				return response
			}
			fork := testfixture.ForkRoot(t, initial)
			response := send(strictAppendRootEvent(t, fork, recordchain.EventContentUpdated))
			{
				var problem struct {
					Code string `json:"code"`
				}
				if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil ||
					response.Code != 422 || problem.Code != "chain_not_extension" ||
					response.Header().Get("Content-Type") != "application/problem+json" {
					t.Fatalf("rejected write = %d, %s, %v", response.Code, response.Body.String(), err)
				}
			}
			response = send(strictAppendRootEvent(t, initial, recordchain.EventOwnerReplaced))
			var pending struct {
				PendingSHA256 string `json:"pendingSha256"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &pending); err != nil ||
				response.Code != 202 || pending.PendingSHA256 == "" ||
				response.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("held replacement = %d, %s, %v", response.Code, response.Body.String(), err)
			}
			root, err := store.GetObject("owner", strictCommitVaultID, "root")
			if err != nil || root.Version != 1 || !bytes.Equal(root.Body, initial) {
				t.Fatalf("root changed after rejection: version %d, %v", root.Version, err)
			}
			if _, err := store.GetObject("owner", strictCommitVaultID, itemID); !errors.Is(err, hosted.ErrNotFound) {
				t.Fatalf("item after rejection = %v", err)
			}
			if err := store.CancelOwnerReplacement(strictCommitVaultID, "owner", true); err != nil {
				t.Fatalf("cancel held replacement = %v", err)
			}
			valid := strictAppendRootEvent(t, initial, recordchain.EventContentUpdated)
			if response := send(valid); response.Code != http.StatusOK {
				t.Fatalf("valid retry = %d, %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestStrictHTTPCreateUnsupportedRootVersion(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	good := strictCreationRoot(t, strictCommitVaultID)
	send := func(root []byte) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(vaultapi.CreateVaultRequest{VaultId: strictCommitVaultID,
			Entries: []vaultapi.CommitEntry{{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, Body: &root}}})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults", bytes.NewReader(body))
		request.Header.Set("X-Foreversafe-Account", "owner")
		request.Header.Set("Idempotency-Key", "root-version")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		return response
	}
	for _, invalid := range []struct {
		name string
		body []byte
		code string
	}{
		{"version", bytes.Replace(good, []byte(`"version":3`), []byte(`"version":4`), 1), "unsupported_version"},
		{"owner", bytes.Replace(good, []byte(`"kem_public":"`), []byte(`"kem_public":"!`), 1), "invalid_object"},
		{"recovery", bytes.Replace(good, []byte(`"share_set":1`), []byte(`"share_set":0`), 1), "invalid_object"},
		{"content", strictInvalidRootContent(good), "invalid_object"},
		{"audit", strictInvalidRootAudit(good), "invalid_object"},
		{"audit-payload", strictInvalidRootAuditPayload(good), "invalid_object"},
		{"audit-link", strictInvalidRootAuditLink(good), "invalid_object"},
		{"signature", testfixture.CorruptRootSignature(t, good), "unauthorised_signer"},
		{"content-hash", testfixture.CorruptRootContent(t, good), "body_hash_mismatch"},
		{"policy-mismatch", testfixture.RootRecoveryMismatch(t, good), "invalid_object"},
	} {
		response := send(invalid.body)
		if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"`+invalid.code+`"`) {
			t.Fatalf("%s create = %d, %s", invalid.name, response.Code, response.Body.String())
		}
	}
	if _, _, err := store.GetVaultContext(context.Background(), "owner", strictCommitVaultID); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("unsupported create left a vault: %v", err)
	}
	if response := send(good); response.Code != http.StatusCreated {
		t.Fatalf("valid retry = %d, %s", response.Code, response.Body.String())
	}
}

func TestStrictCommitStaleEntryRollsBack(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault(strictCommitVaultID, "owner")
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	itemID, itemBody := strictCommitItem(t, 1)
	initial := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	if _, err := store.PutObject("owner", "root", strictCommitVaultID, "root", initial, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject("owner", "item", strictCommitVaultID, itemID, itemBody, 0, true); err != nil {
		t.Fatal(err)
	}
	next := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))
	response, err := vaultapi.NewController(store).CommitV1(ctx, vaultapi.CommitV1RequestObject{
		VaultId: strictCommitVaultID, Params: vaultapi.CommitV1Params{IdempotencyKey: "batch"},
		Body: &vaultapi.CommitV1JSONRequestBody{Entries: []vaultapi.CommitEntry{
			{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &next},
			{ObjectId: itemID, Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 2, Body: &itemBody},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	conflict, ok := response.(vaultapi.CommitV1409ApplicationProblemPlusJSONResponse)
	if !ok || conflict.CurrentVersion == nil || *conflict.CurrentVersion != 1 {
		t.Fatalf("stale commit response = %T", response)
	}
	object, err := store.GetObject("owner", strictCommitVaultID, "root")
	if err != nil || object.Version != 1 || !bytes.Equal(object.Body, initial) {
		t.Fatalf("root after stale commit = %+v, %v", object, err)
	}
}

func TestStrictPostgresCommitRollbackAndReplay(t *testing.T) {
	t.Parallel()

	dsn := os.Getenv("FOREVERSAFE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	ctx := context.Background()
	if err := admin.PingContext(ctx); err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	schema := fmt.Sprintf("hosted_commit_controller_%d", os.Getpid())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	}()
	db, err := sql.Open("pgx", dsn+" search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := hosted.OpenPostgres(dsn + " search_path=" + schema)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVault(ctx, strictCommitVaultID, "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	compartment := recordchain.FormatUUID(strictCommitCompartmentID())
	header := "compartment." + compartment
	if _, err := db.ExecContext(ctx, `INSERT INTO hosted_compartments(vault_id,compartment_id) VALUES ($1,$2)`, strictCommitVaultID, compartment); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO hosted_objects(vault_id,object_id,current_version,state,body_hash,size_bytes,kind,updated_at)
		VALUES ($1,$2,1,'active','fixture',0,'compartment',NOW())`, strictCommitVaultID, header); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO hosted_object_versions(vault_id,object_id,version,body,body_hash,size_bytes,operation,created_at)
		VALUES ($1,$2,1,''::bytea,'fixture',0,'put',NOW())`, strictCommitVaultID, header); err != nil {
		t.Fatal(err)
	}
	initial := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	if _, err := store.PutObject(ctx, "owner", "initial", strictCommitVaultID, "root", initial, 0, true); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	vaultapi.InjectHandler(mux, vaultapi.NewController(store))
	post := func(key string, entries []vaultapi.CommitEntry) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(vaultapi.CommitRequest{Entries: entries})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/vaults/"+strictCommitVaultID+"/commits", bytes.NewReader(body))
		request.Header.Set("X-Foreversafe-Account", "owner")
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		return response
	}
	itemID, itemBody := strictCommitItem(t, 1)
	next := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))
	entries := []vaultapi.CommitEntry{
		{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 1, Body: &next},
		{ObjectId: itemID, Operation: vaultapi.CommitEntryOperationPut, Body: &itemBody},
	}
	var wrongEvent recordchain.ItemEvent
	if err := json.Unmarshal(itemBody, &wrongEvent); err != nil {
		t.Fatal(err)
	}
	wrongEvent.VaultID[0] ^= 1
	wrongBody, err := json.Marshal(wrongEvent)
	if err != nil {
		t.Fatal(err)
	}
	put := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/"+strictCommitVaultID+"/objects/"+itemID, bytes.NewReader(wrongBody))
	put.Header.Set("X-Foreversafe-Account", "owner")
	put.Header.Set("Idempotency-Key", "rejected-put")
	put.Header.Set("If-None-Match", "*")
	put.Header.Set("Content-Type", "application/vnd.foreversafe.object")
	putResponse := httptest.NewRecorder()
	mux.ServeHTTP(putResponse, put)
	if putResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(putResponse.Body.String(), `"vault_id_mismatch"`) {
		t.Fatalf("mismatched put = %d, %s", putResponse.Code, putResponse.Body.String())
	}
	wrongEntries := append([]vaultapi.CommitEntry(nil), entries...)
	wrongEntries[1].Body = &wrongBody
	if response := post("batch", wrongEntries); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"vault_id_mismatch"`) {
		t.Fatalf("mismatched commit = %d, %s", response.Code, response.Body.String())
	}
	for range 2 {
		response := post("batch", entries)
		var result vaultapi.CommitResult
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || response.Code != http.StatusOK ||
			len(result.Entries) != 2 || result.Entries[0].ChangeSeq != 0 || result.Entries[1].ChangeSeq != 1 {
			t.Fatalf("commit/replay = %d, %s", response.Code, response.Body.String())
		}
	}
	staleRoot := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":3}`))
	stale := []vaultapi.CommitEntry{
		{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 2, Body: &staleRoot},
		{ObjectId: itemID, Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 2, Body: &itemBody},
	}
	if response := post("stale", stale); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"currentVersion":1`) {
		t.Fatalf("stale commit = %d, %s", response.Code, response.Body.String())
	}
	if _, err := db.ExecContext(ctx, `
		CREATE FUNCTION reject_item_version() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF NEW.object_id LIKE 'item.%' THEN RAISE EXCEPTION 'injected failure'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER reject_item_version BEFORE INSERT ON hosted_object_versions
		FOR EACH ROW EXECUTE FUNCTION reject_item_version()`); err != nil {
		t.Fatal(err)
	}
	newItemID, newItem := strictCommitItem(t, 2)
	failing := []vaultapi.CommitEntry{
		{ObjectId: "root", Operation: vaultapi.CommitEntryOperationPut, ExpectedVersion: 2, Body: &staleRoot},
		{ObjectId: newItemID, Operation: vaultapi.CommitEntryOperationPut, Body: &newItem},
	}
	if response := post("failure", failing); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("injected failure = %d, %s", response.Code, response.Body.String())
	}
	root, err := store.GetObject(ctx, "owner", strictCommitVaultID, "root")
	if err != nil || root.Version != 2 || !bytes.Equal(root.Body, next) {
		t.Fatalf("root after failures = %+v, %v", root, err)
	}
	if _, err := store.GetObject(ctx, "owner", strictCommitVaultID, newItemID); !errors.Is(err, hosted.ErrNotFound) {
		t.Fatalf("new item after failure = %v", err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", strictCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 2 {
		t.Fatalf("root versions after failures = %+v, %v", versions, err)
	}
	var keys int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM hosted_idempotency WHERE account_id='owner'`).Scan(&keys); err != nil || keys != 2 {
		t.Fatalf("idempotency records after failures = %d, %v", keys, err)
	}
	var seq, count int
	if err := db.QueryRowContext(ctx, `SELECT change_seq FROM hosted_compartments WHERE vault_id=$1`, strictCommitVaultID).Scan(&seq); err != nil || seq != 1 {
		t.Fatalf("change sequence after failures = %d, %v", seq, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_change_entries WHERE vault_id=$1`, strictCommitVaultID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("change entries after failures = %d, %v", count, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE hosted_compartments SET policy_generation=2 WHERE vault_id=$1`, strictCommitVaultID); err != nil {
		t.Fatal(err)
	}
	putItem := func(key string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/"+strictCommitVaultID+"/objects/"+newItemID, bytes.NewReader(newItem))
		req.Header.Set("X-Foreversafe-Account", "owner")
		req.Header.Set("Idempotency-Key", key)
		req.Header.Set("If-None-Match", "*")
		req.Header.Set("Content-Type", "application/vnd.foreversafe.object")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	response := putItem("stale-policy")
	var problem struct {
		Code              string `json:"code"`
		CurrentGeneration *int   `json:"currentGeneration"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil || response.Code != http.StatusConflict ||
		problem.Code != "stale_policy" || problem.CurrentGeneration == nil || *problem.CurrentGeneration != 2 {
		t.Fatalf("stale policy = %d %s, %v", response.Code, response.Body.String(), err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE hosted_compartments SET restore_fence=TRUE WHERE vault_id=$1`, strictCommitVaultID); err != nil {
		t.Fatal(err)
	}
	response = putItem("fenced")
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil || response.Code != http.StatusLocked || problem.Code != "restore_fence" {
		t.Fatalf("restore fence = %d %s, %v", response.Code, response.Body.String(), err)
	}
}

func strictCommitItem(t *testing.T, itemByte byte) (string, []byte) {
	t.Helper()
	nonce := make([]byte, recordchain.ItemNonceSize)
	ciphertext := make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize)
	hash := recordchain.ItemBodyHash(nonce, ciphertext)
	event := &recordchain.ItemEvent{
		Format: recordchain.ItemFormat, Version: recordchain.ItemVersion,
		VaultID: bytes.Repeat([]byte{3}, 16), CompartmentID: strictCommitCompartmentID(),
		ItemID: bytes.Repeat([]byte{itemByte}, 16), Seq: 1,
		Prev: make([]byte, recordchain.HashSize), Kind: recordchain.KindPut,
		PolicyGeneration: 1, BodySHA256: hash[:], Nonce: nonce, Ciphertext: ciphertext, SignerFingerprint: make([]byte, 16),
		Signature: make([]byte, recordchain.ItemSignatureSize),
	}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return event.ObjectID(), body
}

func strictCommitCompartmentID() []byte {
	id := bytes.Repeat([]byte{1}, 16)
	id[6], id[8] = 0x41, 0x81
	return id
}

func TestCommitStillAcceptsSingleObjectPut(t *testing.T) {
	t.Parallel()

	store := hosted.NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	ctx := vaultapi.WithAccount(context.Background(), "owner")
	body := []byte(strictRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","root":true}`))
	response, err := vaultapi.NewController(store).CommitV1(ctx, vaultapi.CommitV1RequestObject{
		VaultId: "01010101010101010101010101010101", Params: vaultapi.CommitV1Params{IdempotencyKey: "single"},
		Body: &vaultapi.CommitV1JSONRequestBody{Entries: []vaultapi.CommitEntry{
			{Operation: vaultapi.CommitEntryOperationPut, ObjectId: "root", Body: &body},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := response.(vaultapi.CommitV1200JSONResponse); !ok {
		t.Fatalf("single put response = %T", response)
	}
	object, err := store.GetObject("owner", "01010101010101010101010101010101", "root")
	if err != nil || object.Version != 1 || string(object.Body) != string(body) {
		t.Fatalf("single put object = %+v, %v", object, err)
	}
}

func TestStrictCoreVaultOperations(t *testing.T) {
	t.Parallel()
	store := hosted.NewStore()
	controller := vaultapi.NewController(store)
	ctx := vaultapi.WithAccount(context.Background(), "owner")

	limits, err := controller.GetLimitsV1(ctx, vaultapi.GetLimitsV1RequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := limits.(vaultapi.GetLimitsV1200JSONResponse); !ok {
		t.Fatalf("limits response = %T", limits)
	}
	pending := true
	body := strictCreationRoot(t, strictCommitVaultID)
	created, err := controller.CreateVaultV1(ctx, vaultapi.CreateVaultV1RequestObject{
		Params: vaultapi.CreateVaultV1Params{IdempotencyKey: "create-key"},
		Body: &vaultapi.CreateVaultV1JSONRequestBody{
			VaultId: strictCommitVaultID, Pending: &pending,
			Entries: []vaultapi.CommitEntry{{
				Operation: vaultapi.CommitEntryOperationPut, ObjectId: "root", ExpectedVersion: 0,
				Body: &body,
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := created.(vaultapi.CreateVaultV1201JSONResponse); !ok {
		t.Fatalf("create response = %T", created)
	}
	includePending := true
	listed, err := controller.ListVaultsV1(ctx, vaultapi.ListVaultsV1RequestObject{
		Params: vaultapi.ListVaultsV1Params{IncludePending: &includePending},
	})
	if err != nil {
		t.Fatal(err)
	}
	page := listed.(vaultapi.ListVaultsV1200JSONResponse)
	if page.TotalElements != 1 {
		t.Fatalf("vault count = %d", page.TotalElements)
	}
	activated, err := controller.ActivateVaultV1(ctx, vaultapi.ActivateVaultV1RequestObject{
		VaultId: strictCommitVaultID, Params: vaultapi.ActivateVaultV1Params{IdempotencyKey: "activate-key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := activated.(vaultapi.ActivateVaultV1204Response); !ok {
		t.Fatalf("activate response = %T", activated)
	}
	detail, err := controller.GetVaultV1(ctx, vaultapi.GetVaultV1RequestObject{VaultId: strictCommitVaultID})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := detail.(vaultapi.GetVaultV1200JSONResponse); !ok {
		t.Fatalf("vault detail = %T", detail)
	}
	objects, err := controller.ListObjectsV1(ctx, vaultapi.ListObjectsV1RequestObject{VaultId: strictCommitVaultID})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := objects.(vaultapi.ListObjectsV1200JSONResponse); !ok {
		t.Fatalf("objects response = %T", objects)
	}
}
