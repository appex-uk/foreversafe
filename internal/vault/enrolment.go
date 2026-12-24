package vault

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/strictjson"
	"golang.org/x/text/unicode/norm"
)

const enrolmentRequestFormat = "foreversafe-enrolment-request"

// ErrBadEnrolmentRequest indicates a malformed or invalidly signed request.
var ErrBadEnrolmentRequest = errors.New("vault: invalid enrolment request")

// EnrolmentRequest proves possession of a compartment signing key. It does
// not authenticate the sender; the fingerprint must be verified out of band.
type EnrolmentRequest struct {
	Format       string       `json:"format"`
	Version      int          `json:"version"`
	KEMPublic    crypto.Bytes `json:"kem_public"`
	SigPublic    crypto.Bytes `json:"sig_public"`
	ProposedName string       `json:"proposed_name"`
	Created      int64        `json:"created"`
	Signature    crypto.Bytes `json:"signature"`
}

func validEnrolmentName(name string) bool {
	if !utf8.ValidString(name) || !norm.NFC.IsNormalString(name) ||
		strings.TrimSpace(name) != name || strings.EqualFold(name, "owner") {
		return false
	}
	count := utf8.RuneCountInString(name)
	if count < 1 || count > 64 {
		return false
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != ' ' && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

func (r *EnrolmentRequest) message() []byte {
	return crypto.Enc([]byte("foreversafe/v3/enrolment-request"), r.KEMPublic, r.SigPublic,
		[]byte(r.ProposedName), crypto.I64(r.Created))
}

// NewEnrolmentRequest signs a request using a compartment key pair.
func NewEnrolmentRequest(keys *crypto.CompartmentKeys, name string, now int64) (*EnrolmentRequest, error) {
	if keys == nil || keys.KEM == nil || keys.Sig == nil || !validEnrolmentName(name) || now < 0 {
		return nil, ErrBadEnrolmentRequest
	}
	r := &EnrolmentRequest{
		Format: enrolmentRequestFormat, Version: 1,
		KEMPublic: keys.KEM.PublicKey().Bytes(), SigPublic: keys.Sig.PublicKey().Bytes(),
		ProposedName: name, Created: now,
	}
	signature, err := keys.Sig.Sign(nil, r.message(), &mldsa.Options{Context: "foreversafe/v3/enrolment"})
	if err != nil {
		return nil, fmt.Errorf("%w: signing: %v", ErrBadEnrolmentRequest, err)
	}
	r.Signature = signature
	return r, nil
}

// ParseEnrolmentRequest strictly decodes and verifies a signed request.
func ParseEnrolmentRequest(data []byte) (*EnrolmentRequest, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%w: request exceeds size limit", ErrBadEnrolmentRequest)
	}
	type requestAlias EnrolmentRequest
	var r EnrolmentRequest
	wire := struct {
		*requestAlias
		Created *int64 `json:"created"`
	}{requestAlias: (*requestAlias)(&r)}
	if err := strictjson.Unmarshal(data, &wire); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadEnrolmentRequest, err)
	}
	if wire.Created == nil {
		return nil, fmt.Errorf("%w: missing created", ErrBadEnrolmentRequest)
	}
	r.Created = *wire.Created
	if r.Format != enrolmentRequestFormat || r.Version != 1 || r.Created < 0 ||
		!validEnrolmentName(r.ProposedName) || len(r.KEMPublic) != kemPublicSize ||
		len(r.SigPublic) != sigPublicSize || len(r.Signature) != 3309 {
		return nil, ErrBadEnrolmentRequest
	}
	if _, err := crypto.ParseKEMPublicKey(r.KEMPublic); err != nil {
		return nil, fmt.Errorf("%w: KEM public key: %v", ErrBadEnrolmentRequest, err)
	}
	publicKey, err := crypto.ParseMLDSAPublicKey(r.SigPublic)
	if err != nil {
		return nil, fmt.Errorf("%w: signing public key: %v", ErrBadEnrolmentRequest, err)
	}
	if err := mldsa.Verify(publicKey, r.message(), r.Signature,
		&mldsa.Options{Context: "foreversafe/v3/enrolment"}); err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrBadEnrolmentRequest, err)
	}
	return &r, nil
}

const accessBundleFormat = "foreversafe-access-bundle"

var ErrBadAccessBundle = errors.New("vault: invalid access bundle")

type AccessOwnerKey struct {
	Epoch     uint32       `json:"epoch"`
	SigPublic crypto.Bytes `json:"sig_public"`
}

type AccessBundle struct {
	Format           string           `json:"format"`
	Version          int              `json:"version"`
	VaultID          crypto.Bytes     `json:"vault_id"`
	CompartmentID    crypto.Bytes     `json:"compartment_id"`
	SlotIndex        uint32           `json:"slot_index"`
	PolicyGeneration uint32           `json:"policy_generation"`
	OwnerEpoch       uint32           `json:"owner_epoch"`
	OwnerKeys        []AccessOwnerKey `json:"owner_keys"`
	Locator          string           `json:"locator"`
	Created          int64            `json:"created"`
	Signature        crypto.Bytes     `json:"signature"`
}

func (b *AccessBundle) ownerKeyFields() []byte {
	fields := make([][]byte, 0, len(b.OwnerKeys)*2)
	for _, key := range b.OwnerKeys {
		fields = append(fields, crypto.U32(key.Epoch), key.SigPublic)
	}
	return crypto.Enc(fields...)
}

func (b *AccessBundle) message() []byte {
	return crypto.Enc([]byte("foreversafe/v3/access-bundle"), b.VaultID, b.CompartmentID,
		crypto.U32(b.SlotIndex), crypto.U32(b.PolicyGeneration), crypto.U32(b.OwnerEpoch),
		b.ownerKeyFields(), []byte(b.Locator), crypto.I64(b.Created))
}

func NewAccessBundle(owner *crypto.OwnerKeys, vaultID crypto.VaultID, compartmentID crypto.CompartmentID,
	slotIndex, policyGeneration, ownerEpoch uint32, history []recordchain.OwnerKey, locator string, now int64) (*AccessBundle, error) {
	if owner == nil || now < 0 || len(history) == 0 || ownerEpoch >= uint32(len(history)) {
		return nil, ErrBadAccessBundle
	}
	keys := make([]AccessOwnerKey, len(history))
	for i, key := range history {
		if key.Epoch != uint32(i) || len(key.SigPublic) != sigPublicSize {
			return nil, ErrBadAccessBundle
		}
		keys[i] = AccessOwnerKey{Epoch: key.Epoch, SigPublic: append(crypto.Bytes(nil), key.SigPublic...)}
	}
	current := history[ownerEpoch]
	if !bytes.Equal(owner.Sig.PublicKey().Bytes(), current.SigPublic) {
		return nil, ErrBadAccessBundle
	}
	b := &AccessBundle{
		Format: accessBundleFormat, Version: 1,
		VaultID: append(crypto.Bytes(nil), vaultID[:]...), CompartmentID: append(crypto.Bytes(nil), compartmentID[:]...),
		SlotIndex: slotIndex, PolicyGeneration: policyGeneration, OwnerEpoch: ownerEpoch,
		OwnerKeys: keys, Locator: locator, Created: now,
	}
	signature, err := owner.Sig.Sign(nil, b.message(), &mldsa.Options{Context: "foreversafe/v3/access"})
	if err != nil {
		return nil, fmt.Errorf("%w: signing: %v", ErrBadAccessBundle, err)
	}
	b.Signature = signature
	return b, nil
}

func (b *AccessBundle) OwnerCheckCode() string {
	if b.OwnerEpoch >= uint32(len(b.OwnerKeys)) {
		return ""
	}
	pub := b.OwnerKeys[b.OwnerEpoch].SigPublic
	fp := privateOwnerFingerprint(pub)
	hex := fmt.Sprintf("%x", fp[:])
	if len(hex) <= 12 {
		return hex
	}
	return hex[len(hex)-12:]
}

func (b *AccessBundle) RequireOwnerCheckCode(code string) error {
	if len(code) != 12 || b.OwnerCheckCode() != strings.ToLower(code) {
		return ErrBadAccessBundle
	}
	return nil
}

func ParseAccessBundle(data []byte) (*AccessBundle, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%w: bundle exceeds size limit", ErrBadAccessBundle)
	}
	type bundleAlias AccessBundle
	var b AccessBundle
	wire := struct {
		*bundleAlias
		Created *int64 `json:"created"`
	}{bundleAlias: (*bundleAlias)(&b)}
	if err := strictjson.Unmarshal(data, &wire); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadAccessBundle, err)
	}
	if wire.Created == nil {
		return nil, fmt.Errorf("%w: missing created", ErrBadAccessBundle)
	}
	b.Created = *wire.Created
	if b.Format != accessBundleFormat || b.Version != 1 || b.Created < 0 ||
		len(b.VaultID) != crypto.VaultIDSize || len(b.CompartmentID) != 16 ||
		b.OwnerEpoch >= uint32(len(b.OwnerKeys)) || len(b.OwnerKeys) > 64 ||
		len(b.Signature) != 3309 {
		return nil, ErrBadAccessBundle
	}
	for i, key := range b.OwnerKeys {
		if key.Epoch != uint32(i) || len(key.SigPublic) != sigPublicSize {
			return nil, ErrBadAccessBundle
		}
		if _, err := crypto.ParseMLDSAPublicKey(key.SigPublic); err != nil {
			return nil, fmt.Errorf("%w: owner key: %v", ErrBadAccessBundle, err)
		}
	}
	current := b.OwnerKeys[b.OwnerEpoch]
	publicKey, err := crypto.ParseMLDSAPublicKey(current.SigPublic)
	if err != nil {
		return nil, fmt.Errorf("%w: owner key: %v", ErrBadAccessBundle, err)
	}
	if err := mldsa.Verify(publicKey, b.message(), b.Signature, &mldsa.Options{Context: "foreversafe/v3/access"}); err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrBadAccessBundle, err)
	}
	return &b, nil
}

const ownerReplacementCancelFormat = "foreversafe-owner-replacement-cancel"

var ErrBadOwnerReplacementCancel = errors.New("vault: invalid owner replacement cancellation")

// OwnerReplacementCancel is the typed, current-owner-signed statement that
// withdraws a held owner replacement.
type OwnerReplacementCancel struct {
	Format      string       `json:"format"`
	Version     int          `json:"version"`
	VaultID     crypto.Bytes `json:"vault_id"`
	PendingHash crypto.Bytes `json:"pending_hash"`
	OwnerEpoch  uint32       `json:"owner_epoch"`
	Signature   crypto.Bytes `json:"signature"`
}

func (c *OwnerReplacementCancel) message() []byte {
	return crypto.Enc([]byte("foreversafe/v3/cancel-replacement"), c.VaultID,
		c.PendingHash, crypto.U32(c.OwnerEpoch))
}

// NewOwnerReplacementCancel signs a cancellation under the current owner key.
func NewOwnerReplacementCancel(owner *crypto.OwnerKeys, ownerEpoch uint32,
	vaultID crypto.VaultID, pendingHash [sha256.Size]byte) (*OwnerReplacementCancel, error) {
	if owner == nil {
		return nil, ErrBadOwnerReplacementCancel
	}
	c := &OwnerReplacementCancel{
		Format: ownerReplacementCancelFormat, Version: 1,
		VaultID:     append(crypto.Bytes(nil), vaultID[:]...),
		PendingHash: append(crypto.Bytes(nil), pendingHash[:]...),
		OwnerEpoch:  ownerEpoch,
	}
	signature, err := owner.Sig.Sign(nil, c.message(), &mldsa.Options{Context: "foreversafe/v3/cancel"})
	if err != nil {
		return nil, fmt.Errorf("%w: signing: %v", ErrBadOwnerReplacementCancel, err)
	}
	c.Signature = signature
	return c, nil
}

// ParseOwnerReplacementCancel strictly decodes and validates a cancellation statement.
func ParseOwnerReplacementCancel(data []byte) (*OwnerReplacementCancel, error) {
	if len(data) > MaxFileSize {
		return nil, ErrBadOwnerReplacementCancel
	}
	var c OwnerReplacementCancel
	if err := strictjson.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadOwnerReplacementCancel, err)
	}
	if c.Format != ownerReplacementCancelFormat || c.Version != 1 ||
		len(c.VaultID) != crypto.VaultIDSize || len(c.PendingHash) != sha256.Size ||
		len(c.Signature) != 3309 {
		return nil, ErrBadOwnerReplacementCancel
	}
	return &c, nil
}

// Verify checks the statement against a specific vault, pending hash and current owner key.
func (c *OwnerReplacementCancel) Verify(ownerSigPublic []byte,
	vaultID crypto.VaultID, pendingHash [sha256.Size]byte) error {
	if c == nil || len(ownerSigPublic) != sigPublicSize ||
		len(c.VaultID) != crypto.VaultIDSize || len(c.PendingHash) != sha256.Size ||
		!bytes.Equal(c.VaultID, vaultID[:]) || !bytes.Equal(c.PendingHash, pendingHash[:]) {
		return ErrBadOwnerReplacementCancel
	}
	publicKey, err := crypto.ParseMLDSAPublicKey(ownerSigPublic)
	if err != nil {
		return ErrBadOwnerReplacementCancel
	}
	if err := mldsa.Verify(publicKey, c.message(), c.Signature,
		&mldsa.Options{Context: "foreversafe/v3/cancel"}); err != nil {
		return ErrBadOwnerReplacementCancel
	}
	return nil
}

// RiskAcknowledgedPayload encodes the root risk acknowledgement event payload.
func RiskAcknowledgedPayload(textVersion uint32, recoveryConfigured bool) []byte {
	recovery := byte(0)
	if recoveryConfigured {
		recovery = 1
	}
	return crypto.Enc(crypto.U32(textVersion), []byte{recovery})
}

// ValidateRiskAcknowledgedPayload validates text and recovery configuration fields.
func ValidateRiskAcknowledgedPayload(payload []byte) error {
	fields, err := crypto.Dec(payload)
	if err != nil || len(fields) != 2 || len(fields[0]) != 4 ||
		len(fields[1]) != 1 || (fields[1][0] != 0 && fields[1][0] != 1) {
		return ErrBadPayload
	}
	return nil
}
