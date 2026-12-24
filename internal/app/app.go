// Package app is the bytes-in, bytes-out service layer over the vault
// library. It performs no file, network or terminal I/O, so the same code
// serves the Wasm client and can be tested natively. Callers own persistence:
// operations that change a vault return its new bytes.
package app

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/vault"
)

// kdfParams chooses key-file KDF parameters; tests lower the cost.
var kdfParams = crypto.DefaultKDFParams

// MinPassphrase is the shortest passphrase accepted for a new key file.
const MinPassphrase = 12

// ErrInvalidInput is returned for arguments the caller got wrong.
var ErrInvalidInput = errors.New("app: invalid input")

// ErrItemLayoutUnsupported is returned when this local client sees a v3
// per-item vault that it has not yet implemented.
var ErrItemLayoutUnsupported = errors.New("app: item-layout vault is not supported by this client")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidInput, fmt.Sprintf(format, a...))
}

func checkPassphrase(p []byte) error {
	if len(p) < MinPassphrase {
		return invalid("passphrase must be at least %d characters", MinPassphrase)
	}
	return nil
}

func protect(kind string, seed, passphrase []byte) ([]byte, error) {
	params, err := kdfParams()
	if err != nil {
		return nil, err
	}
	kf, err := crypto.ProtectKeyFile(kind, seed, passphrase, params)
	if err != nil {
		return nil, err
	}
	data, err := kf.Marshal()
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func loadKeyFile(data, passphrase []byte, kind string) ([]byte, error) {
	kf, err := crypto.ParseKeyFile(data)
	if err != nil {
		return nil, err
	}
	if kf.Kind != crypto.KindOwner && kf.Kind != crypto.KindContact && kf.Kind != crypto.KindCompartment {
		return nil, crypto.ErrKeyFileFormat
	}
	if kf.Kind != kind {
		return nil, invalid("this is a %s key file, a %s key file is needed", kf.Kind, kind)
	}
	return kf.Unprotect(passphrase)
}

func loadKEMKey(data, passphrase []byte) (hpke.PrivateKey, error) {
	seed, err := loadKeyFile(data, passphrase, crypto.KindContact)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return crypto.KEMKeyFromSeed(seed)
}

// ParsePublicKey parses a contact's public key as exchanged between people:
// unpadded base64url text.
func ParsePublicKey(text string) ([]byte, error) {
	var b crypto.Bytes
	if err := b.UnmarshalText(bytes.TrimSpace([]byte(text))); err != nil {
		return nil, invalid("public key: %v", err)
	}
	if _, err := crypto.ParseKEMPublicKey(b); err != nil {
		return nil, invalid("not an ML-KEM-768 public key: %v", err)
	}
	return b, nil
}

// PublicKeyFingerprint validates a pasted public key and returns its fingerprint
// (lowercase hex), so a person can compare it with the contact out of band.
func PublicKeyFingerprint(text string) (string, error) {
	b, err := ParsePublicKey(text)
	if err != nil {
		return "", err
	}
	pub, err := crypto.ParseKEMPublicKey(b)
	if err != nil {
		return "", invalid("not an ML-KEM-768 public key: %v", err)
	}
	fp := crypto.Fingerprint(pub)
	return fmt.Sprintf("%x", fp[:]), nil
}

// KeyPair is a new contact key.
type KeyPair struct {
	KeyFile     []byte // passphrase-protected private key file
	PublicKey   string // unpadded base64url, to send to the vault owner
	Fingerprint string // lowercase hex, to confirm out of band
}

type CompartmentKeyPair struct {
	KeyFile     []byte
	KEMPublic   string
	SigPublic   string
	Fingerprint string
}

func GenerateCompartmentKey(passphrase []byte) (*CompartmentKeyPair, error) {
	if err := checkPassphrase(passphrase); err != nil {
		return nil, err
	}
	keys, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		return nil, err
	}
	seed, err := keys.Seed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	file, err := protect(crypto.KindCompartment, seed, passphrase)
	if err != nil {
		return nil, err
	}
	kemText, _ := crypto.Bytes(keys.KEM.PublicKey().Bytes()).MarshalText()
	sigText, _ := crypto.Bytes(keys.Sig.PublicKey().Bytes()).MarshalText()
	sum := sha256.Sum256(crypto.Enc(keys.KEM.PublicKey().Bytes(), keys.Sig.PublicKey().Bytes()))
	return &CompartmentKeyPair{
		KeyFile: file, KEMPublic: string(kemText), SigPublic: string(sigText),
		Fingerprint: fmt.Sprintf("%x", sum[:]),
	}, nil
}

type EnrolmentRequestInfo struct {
	ProposedName string
	Fingerprint  string
	CheckCode    string
	KEMPublic    string
	SigPublic    string
	Created      int64
}

// ExportEnrolmentRequest creates a signed, out-of-band compartment-key request.
// The private key file is never exported or included in the request.
func ExportEnrolmentRequest(keyFile, passphrase []byte, name string, now int64) ([]byte, error) {
	seed, err := loadKeyFile(keyFile, passphrase, crypto.KindCompartment)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	keys, err := crypto.CompartmentKeysFromSeed(seed)
	if err != nil {
		return nil, err
	}
	request, err := vault.NewEnrolmentRequest(keys, name, now)
	if err != nil {
		return nil, err
	}
	return json.Marshal(request)
}

// ParseEnrolmentRequest strictly parses and verifies a collaborator's request.
func ParseEnrolmentRequest(data []byte) (*EnrolmentRequestInfo, error) {
	request, err := vault.ParseEnrolmentRequest(data)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(crypto.Enc(request.KEMPublic, request.SigPublic))
	fingerprint := fmt.Sprintf("%x", sum[:])
	checkCode := fingerprint
	if len(checkCode) > 12 {
		checkCode = checkCode[len(checkCode)-12:]
	}
	kemPublic, _ := crypto.Bytes(request.KEMPublic).MarshalText()
	sigPublic, _ := crypto.Bytes(request.SigPublic).MarshalText()
	return &EnrolmentRequestInfo{
		ProposedName: request.ProposedName,
		Fingerprint:  fingerprint,
		CheckCode:    checkCode,
		KEMPublic:    string(kemPublic),
		SigPublic:    string(sigPublic),
		Created:      request.Created,
	}, nil
}

type AccessBundleInfo struct {
	VaultID          string
	CompartmentID    string
	SlotIndex        uint32
	PolicyGeneration uint32
	OwnerEpoch       uint32
	OwnerCheckCode   string
	bundle           *vault.AccessBundle
}

func (b *AccessBundleInfo) RequireOwnerCheckCode(code string) error {
	if b == nil || b.bundle == nil {
		return vault.ErrBadAccessBundle
	}
	return b.bundle.RequireOwnerCheckCode(code)
}

// ParseAccessBundle strictly parses and verifies an owner-generated access bundle.
func ParseAccessBundle(data []byte) (*AccessBundleInfo, error) {
	bundle, err := vault.ParseAccessBundle(data)
	if err != nil {
		return nil, err
	}
	return &AccessBundleInfo{
		VaultID:          recordchain.FormatUUID(bundle.VaultID),
		CompartmentID:    recordchain.FormatUUID(bundle.CompartmentID),
		SlotIndex:        bundle.SlotIndex,
		PolicyGeneration: bundle.PolicyGeneration,
		OwnerEpoch:       bundle.OwnerEpoch,
		OwnerCheckCode:   bundle.OwnerCheckCode(),
		bundle:           bundle,
	}, nil
}

// GenerateContactKey creates a recovery contact's key pair.
func GenerateContactKey(passphrase []byte) (*KeyPair, error) {
	if err := checkPassphrase(passphrase); err != nil {
		return nil, err
	}
	key, err := crypto.GenerateKEMKey()
	if err != nil {
		return nil, err
	}
	seed, err := key.Bytes()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	file, err := protect(crypto.KindContact, seed, passphrase)
	if err != nil {
		return nil, err
	}
	pub := key.PublicKey()
	text, _ := crypto.Bytes(pub.Bytes()).MarshalText()
	fp := crypto.Fingerprint(pub)
	return &KeyPair{KeyFile: file, PublicKey: string(text), Fingerprint: fmt.Sprintf("%x", fp[:])}, nil
}

// NewContact is a recovery contact supplied by the owner.
type NewContact struct {
	Label     string
	PublicKey string // unpadded base64url
}

func toInput(c NewContact) (vault.ContactInput, error) {
	pub, err := ParsePublicKey(c.PublicKey)
	if err != nil {
		return vault.ContactInput{}, fmt.Errorf("contact %q: %w", c.Label, err)
	}
	return vault.ContactInput{Label: c.Label, KEMPublic: pub}, nil
}

// ContactInfo describes one slot.
type ContactInfo struct {
	Index       int
	Label       string
	Fingerprint string // lowercase hex
}

// Policy is the recovery policy of a vault.
type Policy struct {
	Threshold int
	Total     int
	ShareSet  uint32
}

func contactInfos(c []vault.Contact) []ContactInfo {
	out := make([]ContactInfo, len(c))
	for i, x := range c {
		out[i] = ContactInfo{Index: int(x.Index), Label: x.Label, Fingerprint: fmt.Sprintf("%x", []byte(x.Fingerprint))}
	}
	return out
}

// Report is the result of public-level verification.
type Report struct {
	VaultID  string // lowercase hex
	Policy   Policy
	Events   int
	Head     string // lowercase hex of the newest event hash
	HeadSeq  uint64
	Unproven []uint64 // owner_replaced events whose proof needs the vault secret
}

func report(v *vault.Vault, rep *vault.Report) *Report {
	return &Report{
		VaultID: fmt.Sprintf("%x", []byte(v.VaultID)),
		Policy:  Policy{int(rep.Threshold), int(rep.Total), rep.ShareSet},
		Events:  rep.Length, Head: fmt.Sprintf("%x", rep.Head.Hash[:]), HeadSeq: rep.Head.Seq,
		Unproven: slices.Clone(rep.Unproven),
	}
}

// VerifyVault parses a vault and checks its structure and audit chain without
// any key.
func VerifyVault(data []byte) (*Report, error) {
	rep, _, err := VerifyVaultHistory(data, nil)
	return rep, err
}

// SeenHead is the newest audit event a client has previously accepted for a vault.
type SeenHead struct {
	Seq  uint64
	Hash string // lowercase hex of the event hash
}

// History says how a verified vault relates to a head seen before. The audit
// chain alone cannot reveal a rollback to an older complete copy; remembering
// the highest head per vault can (threat T-13).
type History string

const (
	HistoryNew      History = "new"      // nothing seen before
	HistorySame     History = "same"     // the very head seen before
	HistoryExtends  History = "extends"  // the seen head is in this chain and it has grown
	HistoryRollback History = "rollback" // shorter than what was seen
	HistoryFork     History = "fork"     // another event sits where the seen head was
)

// VerifyVaultHistory is VerifyVault plus a comparison with a previously seen
// head. seen may be nil. It never fails because of the comparison: a rollback
// or fork is reported in the returned History for the caller to act on.
func VerifyVaultHistory(data []byte, seen *SeenHead) (*Report, History, error) {
	v, err := vault.Parse(data)
	if err != nil {
		return nil, "", err
	}
	rep, err := v.Verify(nil)
	if err != nil {
		return nil, "", err
	}
	if seen == nil {
		return report(v, rep), HistoryNew, nil
	}
	hash, err := hex.DecodeString(seen.Hash)
	if err != nil || len(hash) != sha256.Size {
		return nil, "", invalid("seen head must be %d hex characters", 2*sha256.Size)
	}
	var h vault.Head
	h.Seq = seen.Seq
	copy(h.Hash[:], hash)
	switch err := rep.Extends(h); {
	case errors.Is(err, vault.ErrRollback):
		return report(v, rep), HistoryRollback, nil
	case errors.Is(err, vault.ErrFork):
		return report(v, rep), HistoryFork, nil
	case err != nil:
		return nil, "", err
	case rep.Head.Seq == seen.Seq:
		return report(v, rep), HistorySame, nil
	}
	return report(v, rep), HistoryExtends, nil
}

// Session is a vault unlocked with its owner key. Close it when done.
type Session struct {
	owner *crypto.OwnerKeys
	u     *vault.Unlocked
}

// Close zeroises the vault secret on a best-effort basis.
func (s *Session) Close() { s.u.Close() }

// SealPending seals one prepared request with a compartment-scoped key derived
// from the owner key-file seed. The returned bytes contain no operation plaintext.
func (s *Session) SealPending(vaultID, compartmentID string, plaintext []byte) ([]byte, error) {
	seed, err := s.owner.Seed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return crypto.SealQueueSnapshot(seed, vaultID, compartmentID, plaintext)
}

// OpenPending authenticates and opens a prepared request stored on this device.
func (s *Session) OpenPending(vaultID, compartmentID string, snapshot []byte) ([]byte, error) {
	seed, err := s.owner.Seed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return crypto.OpenQueueSnapshot(seed, vaultID, compartmentID, snapshot)
}

// Bytes returns the current vault file.
func (s *Session) Bytes() ([]byte, error) { return s.u.Vault.Marshal() }

// AuditHistory returns the owner chain and its encrypted, non-value details.
func (s *Session) AuditHistory() ([]vault.Event, []vault.AuditDetail) {
	return slices.Clone(s.u.Vault.Audit), slices.Clone(s.u.Contents.AuditDetails)
}

// RemoveRecovery removes the configured recovery circle and records the
// owner-risk acknowledgement for the no-recovery state.
func (s *Session) RemoveRecovery(textVersion uint32, now int64) ([]byte, error) {
	if s.Policy().Total == 0 {
		return nil, invalid("recovery contacts are not configured")
	}
	if err := s.u.RemoveRecovery(s.owner, now, int64(textVersion)); err != nil {
		if errors.Is(err, vault.ErrWrongOwner) {
			return nil, err
		}
		return nil, invalid("%v", err)
	}
	data, err := s.u.Vault.Marshal()
	if err != nil {
		return nil, err
	}
	return data, nil
}

// IsItemLayout reports whether this session has the v3 per-item layout.
func (s *Session) IsItemLayout() bool { return s.u.IsItemLayout() }

// PutPrivate adds or replaces an item only in the named private compartment.
func (s *Session) PutPrivate(compartmentID, name, kind, mime string, value []byte, replace bool, now int64) (vault.Item, error) {
	return s.u.PutPrivateItem(s.owner, now, compartmentID, vault.ItemInput{
		Kind: kind, Name: name, Value: value, MIME: mime,
	}, replace)
}

// RemovePrivate removes an item only from the named private compartment.
func (s *Session) RemovePrivate(compartmentID, name string, now int64) error {
	return s.u.RemovePrivateItem(s.owner, now, compartmentID, name)
}

// RevokePrivate removes a compartment recipient and automatically rotates the
// compartment DEK for the owner and remaining recipients.
func (s *Session) RevokePrivate(compartmentID string, slotIndex uint32, expectedPolicy uint32, now int64) ([]byte, error) {
	if err := s.u.RevokePrivateRecipient(s.owner, now, compartmentID, slotIndex, expectedPolicy); err != nil {
		return nil, err
	}
	return s.Bytes()
}

// AddNamedPrivateRecipient enrols a key in the item-layout policy under the
// owner-chosen, immutable key name.
func (s *Session) AddNamedPrivateRecipient(compartmentID, name, kemText, sigText string, now int64) ([]byte, PrivateRecipientInfo, error) {
	if !s.u.IsItemLayout() {
		return nil, PrivateRecipientInfo{}, invalid("named recipient enrolment requires the item layout")
	}
	kemPublic, err := parsePublicBytes(kemText)
	if err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	sigPublic, err := parsePublicBytes(sigText)
	if err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	if _, err := crypto.ParseKEMPublicKey(kemPublic); err != nil {
		return nil, PrivateRecipientInfo{}, invalid("invalid ML-KEM public key")
	}
	if _, err := crypto.ParseMLDSAPublicKey(sigPublic); err != nil {
		return nil, PrivateRecipientInfo{}, invalid("invalid ML-DSA public key")
	}
	compartment, err := s.u.OpenItemCompartment(s.owner, compartmentID)
	if err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	slot, err := compartment.EnrolRecipient(now, name, kemPublic, sigPublic)
	if err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	if err := s.u.StoreItemCompartment(s.owner, now, compartment); err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	fingerprint := crypto.CompartmentFingerprint(s.u.Vault.ID(), mustCompartmentID(compartmentID), kemPublic, sigPublic)
	data, err := s.Bytes()
	return data, PrivateRecipientInfo{
		Index:       slot,
		Fingerprint: fmt.Sprintf("%x", fingerprint[:]),
		KEMPublic:   kemText,
		SigPublic:   sigText,
	}, err
}

// ExportAccessBundle creates the signed, out-of-band access bundle for an
// active recipient slot. It does not transfer the compartment key or private
// key material.
func (s *Session) ExportAccessBundle(compartmentID string, slotIndex uint32, locator string, now int64) ([]byte, error) {
	if !s.u.IsItemLayout() {
		return nil, invalid("access bundles require the item layout")
	}
	compartment, err := s.u.OpenItemCompartment(s.owner, compartmentID)
	if err != nil {
		return nil, err
	}
	bundle, err := compartment.ExportAccessBundle(slotIndex, locator, now)
	if err != nil {
		return nil, err
	}
	return json.Marshal(bundle)
}

type PrivateRecipientInfo struct {
	Index       uint32
	Fingerprint string
	KEMPublic   string
	SigPublic   string
}

func (s *Session) PrivateRecipients(compartmentID string) ([]PrivateRecipientInfo, uint32, error) {
	for i := range s.u.Vault.PrivateRecords {
		r := &s.u.Vault.PrivateRecords[i]
		if r.CompartmentID == compartmentID {
			out := make([]PrivateRecipientInfo, len(r.Slots))
			var maxIndex uint32
			for j, slot := range r.Slots {
				kem, _ := crypto.Bytes(slot.KEMPublic).MarshalText()
				sig, _ := crypto.Bytes(slot.SigPublic).MarshalText()
				out[j] = PrivateRecipientInfo{
					Index: slot.Index, Fingerprint: fmt.Sprintf("%x", slot.Fingerprint),
					KEMPublic: string(kem), SigPublic: string(sig),
				}
				if slot.Index > maxIndex {
					maxIndex = slot.Index
				}
			}
			return out, r.PolicyGeneration, nil
		}
	}
	return nil, 0, vault.ErrCompartmentNotFound
}

func parsePublicBytes(text string) ([]byte, error) {
	var b crypto.Bytes
	if err := b.UnmarshalText([]byte(text)); err != nil {
		return nil, invalid("public key: %v", err)
	}
	return []byte(b), nil
}

func (s *Session) AddPrivateRecipient(compartmentID, kemText, sigText string, now int64) ([]byte, PrivateRecipientInfo, error) {
	var record *vault.PrivateRecord
	for i := range s.u.Vault.PrivateRecords {
		if s.u.Vault.PrivateRecords[i].CompartmentID == compartmentID {
			record = &s.u.Vault.PrivateRecords[i]
			break
		}
	}
	if record == nil {
		return nil, PrivateRecipientInfo{}, vault.ErrCompartmentNotFound
	}
	kemPublic, err := parsePublicBytes(kemText)
	if err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	sigPublic, err := parsePublicBytes(sigText)
	if err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	if _, err := crypto.ParseKEMPublicKey(kemPublic); err != nil {
		return nil, PrivateRecipientInfo{}, invalid("invalid ML-KEM public key")
	}
	if _, err := crypto.ParseMLDSAPublicKey(sigPublic); err != nil {
		return nil, PrivateRecipientInfo{}, invalid("invalid ML-DSA public key")
	}
	index := uint32(1)
	for _, slot := range record.Slots {
		if slot.Index >= index {
			index = slot.Index + 1
		}
	}
	dek, err := s.u.OpenPrivateCompartmentOwnerDEK(s.owner, record)
	if err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	defer clear(dek)
	if err := s.u.AddPrivateRecipientPublic(record, kemPublic, sigPublic, index, dek); err != nil {
		return nil, PrivateRecipientInfo{}, err
	}
	fingerprint := crypto.CompartmentFingerprint(s.u.Vault.ID(), mustCompartmentID(compartmentID), kemPublic, sigPublic)
	data, err := s.Bytes()
	return data, PrivateRecipientInfo{
		Index: index, Fingerprint: fmt.Sprintf("%x", fingerprint[:]),
		KEMPublic: kemText, SigPublic: sigText,
	}, err
}

func mustCompartmentID(id string) crypto.CompartmentID {
	var out crypto.CompartmentID
	raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err == nil && len(raw) == len(out) {
		copy(out[:], raw)
	}
	return out
}

// Policy returns the current recovery policy.
func (s *Session) Policy() Policy {
	r := s.u.Vault.Recovery
	return Policy{int(r.Threshold), int(r.Total), r.ShareSet}
}

// Contacts lists the recovery contacts.
func (s *Session) Contacts() []ContactInfo { return contactInfos(s.u.Contents.Contacts) }

// ItemInfo describes a stored item without its value.
type ItemInfo struct {
	ID            string
	CompartmentID string
	Name          string
	Kind          string
	MIME          string
	Modified      int64
}

// ItemInput describes a local item to create or replace.
type ItemInput struct {
	Kind  string
	Name  string
	Value []byte
	MIME  string
}

// Items lists stored items sorted by name.
func (s *Session) Items() []ItemInfo {
	out := make([]ItemInfo, 0, len(s.u.Contents.Items))
	if s.u.Contents.IsCompartmentContent() {
		for _, comp := range s.u.Contents.Compartments {
			for _, it := range comp.Items {
				out = append(out, ItemInfo{ID: it.ID, CompartmentID: comp.ID, Name: it.Name, Kind: it.Kind, MIME: it.MIME, Modified: it.Modified})
			}
		}
		for i := range s.u.Vault.PrivateRecords {
			private, err := s.u.OpenPrivateCompartmentOwner(s.owner, &s.u.Vault.PrivateRecords[i])
			if err != nil {
				continue
			}
			for _, it := range private.Items {
				out = append(out, ItemInfo{ID: it.ID, CompartmentID: private.ID, Name: it.Name, Kind: it.Kind, MIME: it.MIME, Modified: it.Modified})
			}
		}
	} else {
		for _, it := range s.u.Contents.Items {
			out = append(out, ItemInfo{ID: it.ID, Name: it.Name, Kind: it.Kind, MIME: it.MIME, Modified: it.Modified})
		}
	}
	slices.SortFunc(out, func(a, b ItemInfo) int { return bytes.Compare([]byte(a.Name), []byte(b.Name)) })
	return out
}

// ItemData is an item's value.
type ItemData struct {
	Kind string
	MIME string
	Data []byte
}

// Get returns the named item.
func (s *Session) Get(name string) (*ItemData, error) {
	if s.u.IsItemLayout() {
		return nil, ErrItemLayoutUnsupported
	}
	it, err := s.u.GetItemByName(name)
	if err != nil {
		return nil, err
	}
	data, err := it.Data()
	if err != nil {
		return nil, err
	}
	return &ItemData{Kind: it.Kind, MIME: it.MIME, Data: data}, nil
}

type CompartmentInfo struct {
	ID          string
	Name        string
	Description string
	Created     int64
	Private     bool
}

func (s *Session) Compartments() []CompartmentInfo {
	out := make([]CompartmentInfo, 0, len(s.u.Contents.Compartments))
	privateIDs := map[string]bool{}
	for _, r := range s.u.Vault.PrivateRecords {
		privateIDs[r.CompartmentID] = true
	}
	for _, c := range s.u.Contents.Compartments {
		out = append(out, CompartmentInfo{ID: c.ID, Name: c.Name, Description: c.Description, Created: c.Created, Private: privateIDs[c.ID]})
	}
	return out
}

func (s *Session) MigrateCompartments(now int64) ([]byte, bool, error) {
	if s.u.IsItemLayout() {
		return nil, false, nil
	}
	if s.u.Vault.Version == vault.Phase2Version && s.u.Contents.IsCompartmentContent() {
		return nil, false, nil
	}
	if err := s.u.MigrateToV2(s.owner, now); err != nil {
		return nil, false, err
	}
	data, err := s.Bytes()
	return data, true, err
}

func (s *Session) CreatePrivateCompartment(name, description string, now int64) ([]byte, CompartmentInfo, error) {
	c, err := s.u.CreatePrivateCompartment(s.owner, now, name, description)
	if err != nil {
		return nil, CompartmentInfo{}, err
	}
	data, err := s.Bytes()
	return data, CompartmentInfo{ID: c.ID, Name: c.Name, Description: c.Description, Created: c.Created, Private: true}, err
}

func (s *Session) CreateCompartment(name, description string, now int64) ([]byte, CompartmentInfo, error) {
	c, err := s.u.CreateCompartment(s.owner, now, name, description)
	if err != nil {
		return nil, CompartmentInfo{}, err
	}
	data, err := s.Bytes()
	return data, CompartmentInfo{ID: c.ID, Name: c.Name, Description: c.Description, Created: c.Created}, err
}

func (s *Session) RenameCompartment(id, name string, now int64) ([]byte, error) {
	if err := s.u.RenameCompartment(s.owner, now, id, name); err != nil {
		return nil, err
	}
	return s.Bytes()
}

func (s *Session) GetIn(id, name string) (*ItemData, error) {
	if s.u.IsItemLayout() {
		return nil, ErrItemLayoutUnsupported
	}
	for i := range s.u.Vault.PrivateRecords {
		if s.u.Vault.PrivateRecords[i].CompartmentID == id {
			c, err := s.u.OpenPrivateCompartmentOwner(s.owner, &s.u.Vault.PrivateRecords[i])
			if err != nil {
				return nil, err
			}
			for _, it := range c.Items {
				if it.Name == name {
					data, err := it.Data()
					if err != nil {
						return nil, err
					}
					return &ItemData{Kind: it.Kind, MIME: it.MIME, Data: data}, nil
				}
			}
			return nil, vault.ErrItemNotFound
		}
	}
	for _, c := range s.u.Contents.Compartments {
		if c.ID == id {
			for _, it := range c.Items {
				if it.Name == name {
					data, err := it.Data()
					if err != nil {
						return nil, err
					}
					return &ItemData{Kind: it.Kind, MIME: it.MIME, Data: data}, nil
				}
			}
			return nil, vault.ErrItemNotFound
		}
	}
	return nil, vault.ErrCompartmentNotFound
}

func (s *Session) PutIn(id string, in vault.ItemInput, replace bool, now int64) ([]byte, error) {
	if s.u.IsItemLayout() {
		return nil, ErrItemLayoutUnsupported
	}
	for i := range s.u.Vault.PrivateRecords {
		if s.u.Vault.PrivateRecords[i].CompartmentID == id {
			if _, err := s.u.PutPrivateItem(s.owner, now, id, in, replace); err != nil {
				return nil, err
			}
			return s.Bytes()
		}
	}
	if _, err := s.u.PutItemIn(s.owner, now, id, in, replace); err != nil {
		return nil, err
	}
	return s.Bytes()
}

func (s *Session) RemoveIn(id, name string, now int64) ([]byte, error) {
	if s.u.IsItemLayout() {
		return nil, ErrItemLayoutUnsupported
	}
	for i := range s.u.Vault.PrivateRecords {
		if s.u.Vault.PrivateRecords[i].CompartmentID == id {
			if err := s.u.RemovePrivateItem(s.owner, now, id, name); err != nil {
				return nil, err
			}
			return s.Bytes()
		}
	}
	if err := s.u.RemoveItemIn(s.owner, now, id, name); err != nil {
		return nil, err
	}
	return s.Bytes()
}

func (s *Session) RenameIn(id, oldName, newName string, now int64) ([]byte, error) {
	if s.u.IsItemLayout() {
		return nil, ErrItemLayoutUnsupported
	}
	for i := range s.u.Vault.PrivateRecords {
		if s.u.Vault.PrivateRecords[i].CompartmentID == id {
			if err := s.u.RenamePrivateItem(s.owner, now, id, oldName, newName); err != nil {
				return nil, err
			}
			return s.Bytes()
		}
	}
	if err := s.u.RenameItemIn(s.owner, now, id, oldName, newName); err != nil {
		return nil, err
	}
	return s.Bytes()
}

func (s *Session) MoveItem(fromID, toID, name string, now int64) ([]byte, error) {
	if s.u.IsItemLayout() {
		return nil, ErrItemLayoutUnsupported
	}
	if err := s.u.MoveItem(s.owner, now, fromID, toID, name); err != nil {
		return nil, err
	}
	return s.Bytes()
}

// Put stores or, with replace, overwrites an item and returns the new vault.
func (s *Session) Put(in vault.ItemInput, replace bool, now int64) ([]byte, error) {
	if s.u.IsItemLayout() {
		return nil, ErrItemLayoutUnsupported
	}
	if _, err := s.u.PutItem(s.owner, now, in, replace); err != nil {
		return nil, err
	}
	return s.Bytes()
}

// PutItem creates or replaces a local item using application-level input.
func (s *Session) PutItem(in ItemInput, replace bool, now int64) ([]byte, error) {
	return s.Put(vault.ItemInput{Kind: in.Kind, Name: in.Name, Value: in.Value, MIME: in.MIME}, replace, now)
}

// Remove deletes an item and returns the vault and its remaining item summaries.
func (s *Session) Remove(name string, now int64) ([]byte, error) {
	if s.u.IsItemLayout() {
		return nil, ErrItemLayoutUnsupported
	}
	if err := s.u.RemoveItem(s.owner, now, name); err != nil {
		return nil, err
	}
	return s.Bytes()
}

// Rename changes an item's name while keeping its id, value and kind.
func (s *Session) Rename(oldName, newName string, now int64) ([]byte, error) {
	if err := s.u.RenameItem(s.owner, now, oldName, newName); err != nil {
		return nil, err
	}
	return s.Bytes()
}

// Rotate replaces S, re-encrypts the content and reissues shares to every
// contact not named in removed. It is the revocation operation.
func (s *Session) Rotate(removed []string, threshold int, now int64) ([]byte, error) {
	if err := s.u.Rotate(s.owner, now, threshold, removed); err != nil {
		return nil, err
	}
	return s.Bytes()
}

// FullOwnerCompromiseRotation replaces the vault secret and owner key, rotates
// every format-3 compartment DEK and returns a passphrase-protected new owner key file.
func (s *Session) FullOwnerCompromiseRotation(newPassphrase []byte, removed []string, threshold int, now int64) ([]byte, []byte, error) {
	if err := checkPassphrase(newPassphrase); err != nil {
		return nil, nil, err
	}
	newOwner, err := crypto.GenerateOwnerKeys()
	if err != nil {
		return nil, nil, err
	}
	seed, err := newOwner.Seed()
	if err != nil {
		return nil, nil, err
	}
	keyFile, err := protect(crypto.KindOwner, seed, newPassphrase)
	clear(seed)
	if err != nil {
		return nil, nil, err
	}
	if err := s.u.FullOwnerCompromiseRotation(s.owner, newOwner, now, threshold, removed); err != nil {
		return nil, nil, err
	}
	s.owner = newOwner
	data, err := s.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return data, keyFile, nil
}

// AddContact adds a recovery contact, re-splitting under the next share set,
// and returns the new vault and the added slot. A threshold of 0 keeps the
// current one.
func (s *Session) AddContact(c NewContact, threshold int, now int64) ([]byte, ContactInfo, error) {
	in, err := toInput(c)
	if err != nil {
		return nil, ContactInfo{}, err
	}
	if err := s.u.AddContact(s.owner, now, in, threshold); err != nil {
		if errors.Is(err, vault.ErrWrongOwner) {
			return nil, ContactInfo{}, err
		}
		return nil, ContactInfo{}, invalid("%v", err)
	}
	data, err := s.Bytes()
	infos := s.Contacts()
	return data, infos[len(infos)-1], err
}

// ConfigureRecovery installs the first recovery circle in one vault update.
func (s *Session) ConfigureRecovery(contacts []NewContact, threshold int, now int64) ([]byte, error) {
	if s.Policy().Total != 0 {
		return nil, invalid("recovery contacts are already configured")
	}
	inputs := make([]vault.ContactInput, len(contacts))
	for i, contact := range contacts {
		in, err := toInput(contact)
		if err != nil {
			return nil, err
		}
		inputs[i] = in
	}
	if err := s.u.Reconfigure(s.owner, now, threshold, inputs); err != nil {
		if errors.Is(err, vault.ErrWrongOwner) {
			return nil, err
		}
		return nil, invalid("%v", err)
	}
	return s.Bytes()
}

// Unlock opens a vault with the owner key file and its passphrase.
func Unlock(vaultData, keyFile, passphrase []byte) (*Session, error) {
	seed, err := loadKeyFile(keyFile, passphrase, crypto.KindOwner)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	owner, err := crypto.OwnerKeysFromSeed(seed)
	if err != nil {
		return nil, err
	}
	v, err := vault.Parse(vaultData)
	if err != nil {
		return nil, err
	}
	u, err := vault.Open(v, owner)
	if err != nil {
		return nil, err
	}
	return &Session{owner: owner, u: u}, nil
}

// ScopedSession exposes only one private compartment to a compartment-key holder.
type ScopedSession struct {
	s    *vault.ScopedSession
	item *vault.ScopedItemSession
	v    *vault.Vault
	file *vault.CompartmentFile
}

func (s *ScopedSession) Close() {}
func (s *ScopedSession) Compartment() vault.Compartment {
	if s.item != nil && s.file != nil {
		return vault.Compartment{
			ID:      recordchain.FormatUUID(s.file.Header.CompartmentID),
			Name:    s.item.Name(),
			Private: true,
		}
	}
	return s.s.Compartment()
}
func (s *ScopedSession) Get(name string) (*vault.Item, error) {
	if s.item != nil {
		return nil, ErrItemLayoutUnsupported
	}
	return s.s.GetItem(name)
}
func (s *ScopedSession) Put(name string, kind string, value []byte, mime string, replace bool, now int64) (vault.Item, error) {
	if s.item != nil {
		return vault.Item{}, ErrItemLayoutUnsupported
	}
	return s.s.PutItem(now, vault.ItemInput{Kind: kind, Name: name, Value: value, MIME: mime}, replace)
}
func (s *ScopedSession) Remove(name string, now int64) error {
	if s.item != nil {
		return ErrItemLayoutUnsupported
	}
	return s.s.RemoveItem(now, name)
}
func (s *ScopedSession) Bytes() ([]byte, error) {
	if s.item != nil {
		return s.v.Marshal()
	}
	s.v.PrivateRecords = replacePrivateRecord(s.v.PrivateRecords, s.s.Record)
	return s.v.Marshal()
}

func replacePrivateRecord(records []vault.PrivateRecord, record *vault.PrivateRecord) []vault.PrivateRecord {
	if record == nil {
		return records
	}
	for i := range records {
		if records[i].CompartmentID == record.CompartmentID {
			records[i] = *record
		}
	}
	return records
}

// UnlockScoped opens a private compartment without exposing owner material,
// recovery policy or other compartments.
func UnlockScoped(vaultData, keyFile, passphrase []byte, compartmentID string, slotIndex int) (*ScopedSession, error) {
	seed, err := loadKeyFile(keyFile, passphrase, crypto.KindCompartment)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	keys, err := crypto.CompartmentKeysFromSeed(seed)
	if err != nil {
		return nil, err
	}
	v, err := vault.Parse(vaultData)
	if err != nil {
		return nil, err
	}
	s, err := vault.OpenScoped(v, keys, compartmentID, uint32(slotIndex))
	if err != nil {
		return nil, err
	}
	return &ScopedSession{s: s, v: v}, nil
}

// UnlockScopedWithBundle pins the owner and compartment before opening an
// item-layout vault with a compartment key.
func UnlockScopedWithBundle(vaultData, keyFile, passphrase, bundleData []byte, ownerCheckCode string) (*ScopedSession, error) {
	bundle, err := vault.ParseAccessBundle(bundleData)
	if err != nil {
		return nil, err
	}
	if err := bundle.RequireOwnerCheckCode(ownerCheckCode); err != nil {
		return nil, err
	}

	seed, err := loadKeyFile(keyFile, passphrase, crypto.KindCompartment)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	keys, err := crypto.CompartmentKeysFromSeed(seed)
	if err != nil {
		return nil, err
	}
	v, err := vault.Parse(vaultData)
	if err != nil {
		return nil, err
	}
	if v.Version != vault.Phase3Version {
		return nil, invalid("access-bundle unlock requires the item layout")
	}
	var vaultID crypto.VaultID
	copy(vaultID[:], bundle.VaultID)
	if vaultID != v.ID() {
		return nil, vault.ErrFormat
	}

	compartmentID := recordchain.FormatUUID(bundle.CompartmentID)
	var file *vault.CompartmentFile
	for i := range v.Compartments {
		if v.Compartments[i].ID() == compartmentID {
			file = &v.Compartments[i]
			break
		}
	}
	if file == nil {
		return nil, vault.ErrCompartmentNotFound
	}

	owners := make([]recordchain.OwnerKey, len(bundle.OwnerKeys))
	for i, key := range bundle.OwnerKeys {
		owners[i] = recordchain.OwnerKey{Epoch: key.Epoch, SigPublic: append([]byte(nil), key.SigPublic...)}
	}
	item, err := vault.OpenScopedItems(vault.OpenScopedParams{
		VaultID:    vaultID,
		Keys:       keys,
		Header:     file.Header,
		Owners:     owners,
		OwnerEpoch: bundle.OwnerEpoch,
	})
	if err != nil {
		return nil, err
	}
	return &ScopedSession{item: item, v: v, file: file}, nil
}

// CreateParams describes a new vault.
type CreateParams struct {
	Threshold              int
	Contacts               []NewContact
	Passphrase             []byte // protects the new owner key file
	Now                    int64
	RiskAcknowledged       bool
	RiskTextVersion        uint32
	RiskRecoveryConfigured bool
}

// CreateResult is a new vault, its owner key file and an open session.
type CreateResult struct {
	Vault        []byte
	OwnerKeyFile []byte
	Contacts     []ContactInfo
	Session      *Session
}

// CreateVault creates a vault and its owner key file. The vault is parsed and
// unlocked in memory before it is returned, so a result is always usable.
func CreateVault(p CreateParams) (*CreateResult, error) {
	if err := checkPassphrase(p.Passphrase); err != nil {
		return nil, err
	}
	inputs := make([]vault.ContactInput, len(p.Contacts))
	for i, c := range p.Contacts {
		in, err := toInput(c)
		if err != nil {
			return nil, err
		}
		inputs[i] = in
	}
	owner, err := crypto.GenerateOwnerKeys()
	if err != nil {
		return nil, err
	}
	u, err := vault.Create(vault.CreateParams{
		Owner: owner, Threshold: p.Threshold, Contacts: inputs, Now: p.Now,
		RiskAcknowledged:       p.RiskAcknowledged,
		RiskTextVersion:        p.RiskTextVersion,
		RiskRecoveryConfigured: p.RiskRecoveryConfigured,
	})
	if err != nil {
		// Everything vault.Create rejects is a problem with what the caller supplied.
		return nil, invalid("%v", err)
	}
	data, err := u.Vault.Marshal()
	if err != nil {
		u.Close()
		return nil, err
	}
	check, err := vault.Parse(data)
	if err == nil {
		var opened *vault.Unlocked
		if opened, err = vault.Open(check, owner); err == nil {
			opened.Close()
		}
	}
	if err != nil {
		u.Close()
		return nil, fmt.Errorf("self-check failed: %w", err)
	}
	seed, err := owner.Seed()
	if err != nil {
		u.Close()
		return nil, err
	}
	defer clear(seed)
	keyFile, err := protect(crypto.KindOwner, seed, p.Passphrase)
	if err != nil {
		u.Close()
		return nil, err
	}
	s := &Session{owner: owner, u: u}
	return &CreateResult{Vault: data, OwnerKeyFile: keyFile, Contacts: s.Contacts(), Session: s}, nil
}
