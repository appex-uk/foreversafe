package vault

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

const ContentVersion = "1.1"
const AuditContentVersion = "1.2"
const PrivateContentVersion = "2"

var (
	ErrCompartmentNotFound   = errors.New("vault: compartment not found")
	ErrCompartmentExists     = errors.New("vault: compartment name already exists")
	ErrAmbiguousItem         = errors.New("vault: item name exists in more than one compartment")
	ErrPrivatePolicyConflict = errors.New("vault: private compartment policy changed concurrently")
)

type Compartment struct {
	ID          string
	Name        string
	Description string
	Created     int64
	Items       []Item
	Policy      *PrivatePolicy
	Private     bool
}

// PrivateRecord is an independently encrypted Phase 2 compartment.
type PrivateRecord recordchain.PrivateRecord
type PrivateEvent = recordchain.PrivateEvent
type PrivateOwnerWrap = recordchain.PrivateOwnerWrap
type CompartmentSlot = recordchain.CompartmentSlot

type contentWire struct {
	Version        string          `json:"version,omitempty"`
	Contacts       []Contact       `json:"contacts"`
	Items          json.RawMessage `json:"items,omitempty"`
	Compartments   json.RawMessage `json:"compartments,omitempty"`
	PrivateRecords []ManifestEntry `json:"private_records,omitempty"`
	AuditDetails   []AuditDetail   `json:"audit_details,omitempty"`
}

type compartmentWire struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	CreatedAt   string     `json:"created_at"`
	Items       []itemWire `json:"items"`
}

type itemWire struct {
	ID        string `json:"id"`
	Key       string `json:"key"`
	Value     string `json:"value"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
	Kind      string `json:"kind"`
	MIME      string `json:"mime,omitempty"`
}

type privateCompartmentWire struct {
	Version     string         `json:"version"`
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	CreatedAt   string         `json:"created_at"`
	Items       []itemWire     `json:"items"`
	Policy      *PrivatePolicy `json:"policy,omitempty"`
}

type PrivatePolicy struct {
	PolicyGeneration uint32             `json:"policy_generation"`
	OwnerEpoch       uint32             `json:"owner_epoch"`
	Keys             []PrivatePolicyKey `json:"keys"`
	Signature        crypto.Bytes       `json:"signature"`
}

type PrivatePolicyKey struct {
	Index             uint32       `json:"index"`
	Fingerprint       crypto.Bytes `json:"fingerprint"`
	Name              string       `json:"name"`
	Role              string       `json:"role"`
	AddedGeneration   uint32       `json:"added_generation"`
	RetiredGeneration *uint32      `json:"retired_generation,omitempty"`
}

func timestamp(n int64) string { return time.Unix(n, 0).UTC().Format(time.RFC3339) }

func parseTimestamp(s string) (int64, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Unix() < 0 {
		return 0, fmt.Errorf("%w: invalid timestamp", ErrFormat)
	}
	return t.Unix(), nil
}

func validUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' || s[14] != '4' ||
		!strings.ContainsRune("89ab", rune(s[19])) {
		return false
	}
	for i, r := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

// IsCompartmentContent reports whether contents use the compartment layout.
func (c *Contents) IsCompartmentContent() bool {
	return c.Version == ContentVersion || c.Version == AuditContentVersion
}

func (c *Contents) syncItems() {
	if !c.IsCompartmentContent() {
		return
	}
	c.Items = nil
	for _, compartment := range c.Compartments {
		c.Items = append(c.Items, compartment.Items...)
	}
}

func (c *Contents) clone() *Contents {
	next := *c
	next.Contacts = slices.Clone(c.Contacts)
	next.Items = slices.Clone(c.Items)
	next.Compartments = slices.Clone(c.Compartments)
	next.Manifest = slices.Clone(c.Manifest)
	next.AuditDetails = slices.Clone(c.AuditDetails)
	for i := range next.Compartments {
		next.Compartments[i].Items = slices.Clone(c.Compartments[i].Items)
	}
	return &next
}

func (c *Contents) marshal() ([]byte, error) {
	contacts := c.Contacts
	if contacts == nil {
		contacts = []Contact{}
	}
	wire := contentWire{Contacts: contacts, PrivateRecords: c.Manifest, AuditDetails: c.AuditDetails}
	var err error
	if c.Version == "" {
		items := c.Items
		if items == nil {
			items = []Item{}
		}
		wire.Items, err = json.Marshal(items)
	} else if c.IsCompartmentContent() {
		wire.Version = c.Version
		compartments := make([]compartmentWire, 0, len(c.Compartments))
		for _, compartment := range c.Compartments {
			w := compartmentWire{ID: compartment.ID, Name: compartment.Name, Description: compartment.Description, CreatedAt: timestamp(compartment.Created), Items: []itemWire{}}
			for _, item := range compartment.Items {
				w.Items = append(w.Items, itemWire{ID: item.ID, Key: item.Name, Value: item.Value, CreatedAt: timestamp(item.Created), UpdatedAt: timestamp(item.Modified), Kind: item.Kind, MIME: item.MIME})
			}
			compartments = append(compartments, w)
		}
		wire.Compartments, err = json.Marshal(compartments)
	} else {
		return nil, fmt.Errorf("%w: unsupported content version %q", ErrFormat, c.Version)
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(wire)
}

func marshalPrivateCompartment(c Compartment) ([]byte, error) {
	w := privateCompartmentWire{
		Version: PrivateContentVersion, ID: c.ID, Name: c.Name,
		Description: c.Description, CreatedAt: timestamp(c.Created), Items: []itemWire{}, Policy: c.Policy,
	}
	for _, item := range c.Items {
		w.Items = append(w.Items, itemWire{
			ID: item.ID, Key: item.Name, Value: item.Value, CreatedAt: timestamp(item.Created),
			UpdatedAt: timestamp(item.Modified), Kind: item.Kind, MIME: item.MIME,
		})
	}
	return json.Marshal(w)
}

func parsePrivateCompartment(data []byte) (*Compartment, error) {
	var w privateCompartmentWire
	if err := strictjson.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("%w: private compartment: %v", ErrFormat, err)
	}
	if (w.Version != PrivateContentVersion && w.Version != "3") || !validUUID(w.ID) ||
		validateName(w.Name) != nil || !utf8.ValidString(w.Description) || w.Items == nil {
		return nil, fmt.Errorf("%w: malformed private compartment", ErrFormat)
	}
	created, err := parseTimestamp(w.CreatedAt)
	if err != nil {
		return nil, err
	}
	c := &Compartment{ID: w.ID, Name: w.Name, Description: w.Description, Created: created, Items: []Item{}, Policy: w.Policy}
	ids := map[string]bool{}
	names := map[string]bool{}
	if w.Policy != nil {
		keyNames := map[string]bool{}
		for _, key := range w.Policy.Keys {
			name := strings.ToLower(key.Name)
			if key.Name == "" || len(key.Name) > 64 || utf8.RuneCountInString(key.Name) > 64 ||
				strings.IndexFunc(key.Name, unicode.IsControl) >= 0 || keyNames[name] ||
				key.Role != "write" {
				return nil, fmt.Errorf("%w: invalid private key policy", ErrFormat)
			}
			keyNames[name] = true
		}
	}
	for _, it := range w.Items {
		created, err := parseTimestamp(it.CreatedAt)
		if err != nil {
			return nil, err
		}
		modified, err := parseTimestamp(it.UpdatedAt)
		if err != nil {
			return nil, err
		}
		item := Item{ID: it.ID, Name: it.Key, Value: it.Value, Kind: it.Kind, MIME: it.MIME, Created: created, Modified: modified}
		value, err := item.Data()
		if err != nil || !validUUID(it.ID) || ids[it.ID] || names[it.Key] ||
			(ItemInput{Kind: it.Kind, Name: it.Key, Value: value, MIME: it.MIME}).validate() != nil {
			return nil, fmt.Errorf("%w: invalid private item", ErrFormat)
		}
		ids[it.ID], names[it.Key] = true, true
		c.Items = append(c.Items, item)
	}
	return c, nil
}

func compartmentIDBytes(id string) (crypto.CompartmentID, error) {
	out, err := recordchain.ParseCompartmentID(id)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return out, nil
}

// Marshal returns strict JSON for a private record.
func (r *PrivateRecord) Marshal() ([]byte, error) {
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ParsePrivateRecord strictly parses and validates a private record.
func ParsePrivateRecord(data []byte) (*PrivateRecord, error) {
	r, err := recordchain.ParsePrivateRecord(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return (*PrivateRecord)(r), nil
}

func (r *PrivateRecord) validate() error {
	if err := (*recordchain.PrivateRecord)(r).Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return nil
}

const (
	privateAuditContext            = recordchain.PrivateAuditContext
	PrivateEventCreated            = recordchain.PrivateEventCreated
	PrivateEventItemAdded          = recordchain.PrivateEventItemAdded
	PrivateEventItemUpdated        = recordchain.PrivateEventItemUpdated
	PrivateEventItemRemoved        = recordchain.PrivateEventItemRemoved
	PrivateEventItemRenamed        = recordchain.PrivateEventItemRenamed
	PrivateEventRecipientRevoked   = recordchain.PrivateEventRecipientRevoked
	PrivateEventCompartmentRenamed = recordchain.PrivateEventCompartmentRenamed
	PrivateEventRecipientEnrolled  = recordchain.PrivateEventRecipientEnrolled
)

func privateOwnerFingerprint(pub []byte) [crypto.FingerprintSize]byte {
	sum := sha256.Sum256(crypto.Enc([]byte("foreversafe/v2/owner"), pub))
	var out [crypto.FingerprintSize]byte
	copy(out[:], sum[:])
	return out
}

func (r *PrivateRecord) RecordHash() [sha256.Size]byte {
	return (*recordchain.PrivateRecord)(r).RecordHash()
}

func appendPrivateEvent(r *PrivateRecord, compartmentID crypto.CompartmentID, now int64,
	typ string, payload []byte, signerFingerprint [crypto.FingerprintSize]byte,
	signer *mldsa.PrivateKey) error {
	prev := make([]byte, sha256.Size)
	if len(r.Audit) > 0 {
		last := &r.Audit[len(r.Audit)-1]
		h := sha256.Sum256(crypto.Enc(last.Message(compartmentID), last.Signature))
		prev = h[:]
	}
	e := &PrivateEvent{Seq: uint64(len(r.Audit)), Time: now, Type: typ,
		Prev: prev, PolicyGeneration: r.PolicyGeneration, RecordGeneration: r.RecordGeneration,
		RecordSHA256: func() []byte { h := r.RecordHash(); return h[:] }(), Payload: payload,
		SignerFingerprint: signerFingerprint[:]}
	sig, err := signer.Sign(nil, e.Message(compartmentID), &mldsa.Options{Context: privateAuditContext})
	if err != nil {
		return err
	}
	e.Signature = sig
	r.Audit = append(r.Audit, *e)
	return nil
}

// Verify validates the per-record chain, record hash and authorised signer.
func (r *PrivateRecord) Verify(vaultID crypto.VaultID, ownerSigPublic []byte) error {
	return r.VerifyOwners(vaultID, [][]byte{ownerSigPublic})
}

// VerifyOwners validates a private audit chain against the owner signing-key
// history plus any active compartment-recipient signers.
func (r *PrivateRecord) VerifyOwners(vaultID crypto.VaultID, ownerSigPublics [][]byte) error {
	if err := (*recordchain.PrivateRecord)(r).VerifyOwners(vaultID, ownerSigPublics); err != nil {
		return fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return nil
}

type PrivateHead = recordchain.PrivateHead

func (r *PrivateRecord) ChainHead(vaultID crypto.VaultID) (PrivateHead, error) {
	head, err := (*recordchain.PrivateRecord)(r).ChainHead(vaultID)
	if errors.Is(err, recordchain.ErrEmptyChain) {
		return PrivateHead{}, ErrEmptyChain
	}
	if err != nil {
		return PrivateHead{}, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return head, nil
}

func (r *PrivateRecord) Extends(vaultID crypto.VaultID, seen PrivateHead) error {
	err := (*recordchain.PrivateRecord)(r).Extends(vaultID, seen)
	switch {
	case errors.Is(err, recordchain.ErrRollback):
		return ErrRollback
	case errors.Is(err, recordchain.ErrFork):
		return ErrFork
	case err != nil:
		return fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return nil
}

// ScopedSession is authorised only for one private compartment.
type ScopedSession struct {
	u           *Unlocked
	keys        *crypto.CompartmentKeys
	index       uint32
	compartment Compartment
	Record      *PrivateRecord
}

func (s *ScopedSession) Close()                   {}
func (s *ScopedSession) Compartment() Compartment { return s.compartment }
func (s *ScopedSession) GetItem(name string) (*Item, error) {
	for i := range s.compartment.Items {
		if s.compartment.Items[i].Name == name {
			return &s.compartment.Items[i], nil
		}
	}
	return nil, ErrItemNotFound
}

func (u *Unlocked) SealPrivateCompartment(owner *crypto.OwnerKeys, now int64, c Compartment) (*PrivateRecord, error) {
	if err := u.checkOwner(owner); err != nil {
		return nil, err
	}
	if now < 0 {
		return nil, errors.New("vault: negative time")
	}
	if !validUUID(c.ID) || validateName(c.Name) != nil {
		return nil, fmt.Errorf("%w: invalid private compartment", ErrFormat)
	}
	compartmentID, err := compartmentIDBytes(c.ID)
	if err != nil {
		return nil, err
	}
	plain, err := marshalPrivateCompartment(c)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	nonce, ciphertext, _, ownerNonce, ownerCiphertext, err := crypto.SealPrivateRecord(
		u.Secret, u.Vault.ID(), compartmentID, 1, 1, plain)
	if err != nil {
		return nil, err
	}
	r := &PrivateRecord{
		Version: PrivateContentVersion, CompartmentID: c.ID,
		PolicyGeneration: 1, RecordGeneration: 1,
		OwnerWrap: PrivateOwnerWrap{Nonce: ownerNonce, Ciphertext: ownerCiphertext},
		Slots:     []CompartmentSlot{},
		Record:    Content{Nonce: nonce, Ciphertext: ciphertext},
	}
	compartmentID, err = compartmentIDBytes(c.ID)
	if err != nil {
		return nil, err
	}
	ownerFP := privateOwnerFingerprint(owner.Sig.PublicKey().Bytes())
	if err := appendPrivateEvent(r, compartmentID, now, PrivateEventCreated, nil, ownerFP, owner.Sig); err != nil {
		return nil, err
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	return r, nil
}

func (u *Unlocked) OpenPrivateCompartmentOwner(owner *crypto.OwnerKeys, r *PrivateRecord) (*Compartment, error) {
	if err := u.checkOwner(owner); err != nil {
		return nil, err
	}
	plain, err := u.openPrivateCompartmentOwner(r)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	compartment, err := parsePrivateCompartment(plain)
	if err != nil {
		return nil, err
	}
	if err := u.validatePrivatePolicy(r, compartment, owner.Sig.PublicKey().Bytes()); err != nil {
		return nil, err
	}
	return compartment, nil
}

// OpenScopedCompartment authorises a compartment key only for the named
// private record and returns a session with no owner or recovery operations.
//
// Deprecated: the draft private-record API. New code uses the item layout (layoutv3.go and
// MigrateToItemLayout); this remains until the clients move over (TASK-089).
func (u *Unlocked) OpenScopedCompartment(keys *crypto.CompartmentKeys, compartmentID string, index uint32) (*ScopedSession, error) {
	var record *PrivateRecord
	for i := range u.Vault.PrivateRecords {
		if u.Vault.PrivateRecords[i].CompartmentID == compartmentID {
			record = &u.Vault.PrivateRecords[i]
			break
		}
	}
	if record == nil {
		return nil, ErrCompartmentNotFound
	}
	compartment, err := u.OpenPrivateCompartmentRecipient(keys, record, index)
	if err != nil {
		return nil, err
	}
	return &ScopedSession{u: u, keys: keys, index: index, compartment: *compartment, Record: record}, nil
}

// OpenScoped opens a private compartment without owner credentials or vault S.
// Format 3 requires OpenScopedPinned instead.
func OpenScoped(v *Vault, keys *crypto.CompartmentKeys, compartmentID string, index uint32) (*ScopedSession, error) {
	if v == nil {
		return nil, ErrFormat
	}
	u := &Unlocked{Vault: v}
	return u.OpenScopedCompartment(keys, compartmentID, index)
}

// ScopedOwnerPin is trusted information obtained independently of the vault.
type ScopedOwnerPin struct {
	VaultID        crypto.VaultID
	CompartmentID  string
	OwnerSigPublic []byte
}

// OpenScopedPinned authenticates the root against a trusted current owner key.
func OpenScopedPinned(v *Vault, keys *crypto.CompartmentKeys, pin ScopedOwnerPin, index uint32) (*ScopedSession, error) {
	if v == nil || !validUUID(pin.CompartmentID) || len(pin.OwnerSigPublic) != sigPublicSize {
		return nil, ErrFormat
	}
	if pin.VaultID != v.ID() || !bytes.Equal(pin.OwnerSigPublic, v.Owner.SigPublic) {
		return nil, ErrWrongOwner
	}
	if _, err := v.Verify(nil); err != nil {
		return nil, fmt.Errorf("verify pinned vault: %w", err)
	}
	u := &Unlocked{Vault: v, scopedOwnerSigPin: bytes.Clone(pin.OwnerSigPublic)}
	return u.OpenScopedCompartment(keys, pin.CompartmentID, index)
}

func clonePrivateRecord(r *PrivateRecord) *PrivateRecord {
	next := *r
	next.OwnerWrap.Nonce = slices.Clone(r.OwnerWrap.Nonce)
	next.OwnerWrap.Ciphertext = slices.Clone(r.OwnerWrap.Ciphertext)
	next.Record.Nonce = slices.Clone(r.Record.Nonce)
	next.Record.Ciphertext = slices.Clone(r.Record.Ciphertext)
	next.Slots = slices.Clone(r.Slots)
	next.RetiredSlots = slices.Clone(r.RetiredSlots)
	next.Audit = slices.Clone(r.Audit)
	return &next
}

func (u *Unlocked) findPrivateRecord(compartmentID string) (*PrivateRecord, error) {
	for i := range u.Vault.PrivateRecords {
		if u.Vault.PrivateRecords[i].CompartmentID == compartmentID {
			return &u.Vault.PrivateRecords[i], nil
		}
	}
	return nil, ErrCompartmentNotFound
}

func (u *Unlocked) resealPrivateAsOwner(owner *crypto.OwnerKeys, now int64, record *PrivateRecord, compartment *Compartment, typ string, payload []byte) error {
	if err := u.checkOwner(owner); err != nil {
		return err
	}
	plain, err := marshalPrivateCompartment(*compartment)
	if err != nil {
		return err
	}
	defer clear(plain)
	compartmentID, err := compartmentIDBytes(record.CompartmentID)
	if err != nil {
		return err
	}
	ownerFP := privateOwnerFingerprint(owner.Sig.PublicKey().Bytes())
	dek, err := u.OpenPrivateCompartmentOwnerDEK(owner, record)
	if err != nil {
		return err
	}
	defer clear(dek)
	nonce, ciphertext, err := crypto.SealPrivateRecordWithDEK(dek, u.Vault.ID(), compartmentID,
		record.PolicyGeneration, record.RecordGeneration, plain)
	if err != nil {
		return err
	}
	record.Record = Content{Nonce: nonce, Ciphertext: ciphertext}
	ownerFP = privateOwnerFingerprint(owner.Sig.PublicKey().Bytes())
	return appendPrivateEvent(record, compartmentID, now, typ, payload, ownerFP, owner.Sig)
}

// Deprecated: the draft private-record API. New code uses the item layout (layoutv3.go and
// MigrateToItemLayout); this remains until the clients move over (TASK-089).
func (u *Unlocked) PutPrivateItem(owner *crypto.OwnerKeys, now int64, compartmentID string, in ItemInput, replace bool) (Item, error) {
	if err := in.validate(); err != nil {
		return Item{}, err
	}
	record, err := u.findPrivateRecord(compartmentID)
	if err != nil {
		return Item{}, err
	}
	nextRecord := clonePrivateRecord(record)
	compartment, err := u.OpenPrivateCompartmentOwner(owner, nextRecord)
	if err != nil {
		return Item{}, err
	}
	i := slices.IndexFunc(compartment.Items, func(item Item) bool { return item.Name == in.Name })
	var result Item
	typ := PrivateEventItemAdded
	if i >= 0 {
		if !replace {
			return Item{}, ErrItemExists
		}
		result = compartment.Items[i]
		result.Kind, result.Value, result.MIME, result.Modified = in.Kind, in.encode(), in.MIME, now
		compartment.Items[i] = result
		typ = PrivateEventItemUpdated
	} else {
		id, err := newItemID()
		if err != nil {
			return Item{}, err
		}
		result = Item{ID: id, Kind: in.Kind, Name: in.Name, Value: in.encode(), MIME: in.MIME, Created: now, Modified: now}
		compartment.Items = append(compartment.Items, result)
	}
	if err := u.resealPrivateAsOwner(owner, now, nextRecord, compartment, typ, crypto.Enc([]byte(result.ID))); err != nil {
		return Item{}, err
	}
	for i := range u.Vault.PrivateRecords {
		if u.Vault.PrivateRecords[i].CompartmentID == compartmentID {
			u.Vault.PrivateRecords[i] = *nextRecord
			break
		}
	}
	return result, nil
}

// Deprecated: the draft private-record API. New code uses the item layout (layoutv3.go and
// MigrateToItemLayout); this remains until the clients move over (TASK-089).
func (u *Unlocked) RemovePrivateItem(owner *crypto.OwnerKeys, now int64, compartmentID, name string) error {
	record, err := u.findPrivateRecord(compartmentID)
	if err != nil {
		return err
	}
	nextRecord := clonePrivateRecord(record)
	compartment, err := u.OpenPrivateCompartmentOwner(owner, nextRecord)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(compartment.Items, func(item Item) bool { return item.Name == name })
	if i < 0 {
		return ErrItemNotFound
	}
	id := compartment.Items[i].ID
	compartment.Items = slices.Delete(compartment.Items, i, i+1)
	if err := u.resealPrivateAsOwner(owner, now, nextRecord, compartment, PrivateEventItemRemoved, crypto.Enc([]byte(id))); err != nil {
		return err
	}
	for i := range u.Vault.PrivateRecords {
		if u.Vault.PrivateRecords[i].CompartmentID == compartmentID {
			u.Vault.PrivateRecords[i] = *nextRecord
			break
		}
	}
	return nil
}

// Deprecated: the draft private-record API. New code uses the item layout (layoutv3.go and
// MigrateToItemLayout); this remains until the clients move over (TASK-089).
func (u *Unlocked) RenamePrivateItem(owner *crypto.OwnerKeys, now int64, compartmentID, oldName, newName string) error {
	if err := validateName(newName); err != nil {
		return err
	}
	if oldName == newName {
		return invalidItem("the new name is the same as the old one")
	}
	record, err := u.findPrivateRecord(compartmentID)
	if err != nil {
		return err
	}
	nextRecord := clonePrivateRecord(record)
	compartment, err := u.OpenPrivateCompartmentOwner(owner, nextRecord)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(compartment.Items, func(item Item) bool { return item.Name == oldName })
	if i < 0 {
		return ErrItemNotFound
	}
	if slices.ContainsFunc(compartment.Items, func(item Item) bool { return item.Name == newName }) {
		return ErrItemExists
	}
	compartment.Items[i].Name = newName
	compartment.Items[i].Modified = now
	if err := u.resealPrivateAsOwner(owner, now, nextRecord, compartment, PrivateEventItemRenamed, crypto.Enc([]byte(compartment.Items[i].ID))); err != nil {
		return err
	}
	for i := range u.Vault.PrivateRecords {
		if u.Vault.PrivateRecords[i].CompartmentID == compartmentID {
			u.Vault.PrivateRecords[i] = *nextRecord
			break
		}
	}
	return nil
}

func (s *ScopedSession) reseal(now int64, typ string, payload []byte) error {
	r := s.Record
	compartmentID, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return err
	}

	// Scoped writes recover the DEK through their active recipient slot.
	var dekCurrent []byte
	for _, slot := range r.Slots {
		if slot.Index != s.index {
			continue
		}
		var fingerprint [crypto.FingerprintSize]byte
		copy(fingerprint[:], slot.Fingerprint)
		ctx := crypto.CompartmentSlotContext{VaultID: s.u.Vault.ID(), CompartmentID: compartmentID,
			Generation: r.PolicyGeneration, Index: s.index, Fingerprint: fingerprint}
		dekCurrent, err = crypto.UnwrapCompartmentDEK(s.keys.KEM, ctx, slot.Wrapped)
		break
	}
	if err != nil || len(dekCurrent) == 0 {
		return crypto.ErrShareAuth
	}
	defer clear(dekCurrent)

	plain, err := marshalPrivateCompartment(s.compartment)
	if err != nil {
		return err
	}
	defer clear(plain)
	nextGeneration := r.RecordGeneration
	nextNonce, nextCiphertext, err := crypto.SealPrivateRecordWithDEK(
		dekCurrent, s.u.Vault.ID(), compartmentID, r.PolicyGeneration, nextGeneration, plain)
	if err != nil {
		return err
	}
	r.RecordGeneration = nextGeneration
	r.Record = Content{Nonce: nextNonce, Ciphertext: nextCiphertext}

	kemPublic := s.keys.KEM.PublicKey().Bytes()
	sigPublic := s.keys.Sig.PublicKey().Bytes()
	wantFP := crypto.CompartmentFingerprint(s.u.Vault.ID(), compartmentID, kemPublic, sigPublic)
	for i := range r.Slots {
		if r.Slots[i].Index == s.index {
			if !bytes.Equal(r.Slots[i].Fingerprint, wantFP[:]) {
				return crypto.ErrShareAuth
			}
		}
	}
	return appendPrivateEvent(r, compartmentID, now, typ, payload, wantFP, s.keys.Sig)
}

func (s *ScopedSession) PutItem(now int64, in ItemInput, replace bool) (Item, error) {
	if err := in.validate(); err != nil {
		return Item{}, err
	}
	i := slices.IndexFunc(s.compartment.Items, func(item Item) bool { return item.Name == in.Name })
	var result Item
	typ := PrivateEventItemAdded
	if i >= 0 {
		if !replace {
			return Item{}, ErrItemExists
		}
		result = s.compartment.Items[i]
		result.Kind, result.Value, result.MIME, result.Modified = in.Kind, in.encode(), in.MIME, now
		s.compartment.Items[i] = result
		typ = PrivateEventItemUpdated
	} else {
		id, err := newItemID()
		if err != nil {
			return Item{}, err
		}
		result = Item{ID: id, Kind: in.Kind, Name: in.Name, Value: in.encode(), MIME: in.MIME, Created: now, Modified: now}
		s.compartment.Items = append(s.compartment.Items, result)
	}
	if err := s.reseal(now, typ, crypto.Enc([]byte(result.ID))); err != nil {
		return Item{}, err
	}
	return result, nil
}

func (s *ScopedSession) RemoveItem(now int64, name string) error {
	i := slices.IndexFunc(s.compartment.Items, func(item Item) bool { return item.Name == name })
	if i < 0 {
		return ErrItemNotFound
	}
	id := s.compartment.Items[i].ID
	s.compartment.Items = slices.Delete(s.compartment.Items, i, i+1)
	return s.reseal(now, PrivateEventItemRemoved, crypto.Enc([]byte(id)))
}

func (u *Unlocked) openPrivateCompartmentOwner(r *PrivateRecord) ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	compartmentID, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return nil, err
	}
	return crypto.OpenPrivateRecord(u.Secret, u.Vault.ID(), compartmentID,
		r.PolicyGeneration, r.RecordGeneration, r.OwnerWrap.Nonce, r.OwnerWrap.Ciphertext,
		r.Record.Nonce, r.Record.Ciphertext)
}

func (u *Unlocked) OpenPrivateCompartmentOwnerDEK(owner *crypto.OwnerKeys, r *PrivateRecord) ([]byte, error) {
	if err := u.checkOwner(owner); err != nil {
		return nil, err
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	compartmentID, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return nil, err
	}
	return crypto.UnwrapCompartmentOwner(u.Secret, u.Vault.ID(), compartmentID,
		r.PolicyGeneration, r.RecordGeneration, r.OwnerWrap.Nonce, r.OwnerWrap.Ciphertext)
}

// AddPrivateRecipient wraps the current DEK to a compartment key without
// resealing the private record.
func (u *Unlocked) AddPrivateRecipient(r *PrivateRecord, keys *crypto.CompartmentKeys, index uint32, dek []byte) error {
	if r == nil || keys == nil {
		return ErrFormat
	}
	if err := r.validate(); err != nil {
		return err
	}
	compartmentID, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return err
	}
	for _, slot := range r.Slots {
		if slot.Index == index {
			return errors.New("vault: duplicate compartment recipient slot")
		}
	}
	kemPublic := keys.KEM.PublicKey().Bytes()
	sigPublic := keys.Sig.PublicKey().Bytes()
	fingerprint := crypto.CompartmentFingerprint(u.Vault.ID(), compartmentID, kemPublic, sigPublic)
	ctx := crypto.CompartmentSlotContext{
		VaultID: u.Vault.ID(), CompartmentID: compartmentID,
		Generation: r.PolicyGeneration, Index: index, Fingerprint: fingerprint,
	}
	wrapped, err := crypto.WrapCompartmentDEK(keys.KEM.PublicKey(), ctx, dek)
	if err != nil {
		return err
	}
	r.Slots = append(r.Slots, CompartmentSlot{
		Index: index, Fingerprint: fingerprint[:], KEMPublic: kemPublic,
		SigPublic: sigPublic, Wrapped: wrapped,
	})
	return r.validate()
}

// AddPrivateRecipientOwner enrols a recipient in a format 3 record and signs
// the owner-only enrolment event.
//
// Deprecated: the draft private-record API. New code uses the item layout (layoutv3.go and
// MigrateToItemLayout); this remains until the clients move over (TASK-089).
func (u *Unlocked) AddPrivateRecipientOwner(owner *crypto.OwnerKeys, r *PrivateRecord, keys *crypto.CompartmentKeys, index uint32, dek []byte, now int64) error {
	if err := u.checkOwner(owner); err != nil {
		return err
	}
	if r == nil || r.Version != "3" || keys == nil {
		return ErrFormat
	}
	if err := u.AddPrivateRecipient(r, keys, index, dek); err != nil {
		return err
	}
	compartmentID, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return err
	}
	plain, err := crypto.OpenPrivateRecordWithDEK(dek, u.Vault.ID(), compartmentID,
		r.PolicyGeneration, r.RecordGeneration, r.Record.Nonce, r.Record.Ciphertext)
	if err != nil {
		return err
	}
	compartment, err := parsePrivateCompartment(plain)
	clear(plain)
	if err != nil {
		return err
	}
	if compartment.Policy == nil {
		return fmt.Errorf("%w: missing format 3 private policy", ErrFormat)
	}
	slot := r.Slots[len(r.Slots)-1]
	compartment.Policy.Keys = append(compartment.Policy.Keys, PrivatePolicyKey{
		Index: slot.Index, Fingerprint: slices.Clone(slot.Fingerprint),
		Name: fmt.Sprintf("slot-%d", slot.Index), Role: "write",
		AddedGeneration: r.PolicyGeneration,
	})
	if err := signPrivatePolicy(owner, u.Vault.ID(), compartmentID, compartment.Policy); err != nil {
		return err
	}
	plain, err = marshalPrivateCompartment(*compartment)
	if err != nil {
		return err
	}
	nonce, ciphertext, err := crypto.SealPrivateRecordWithDEK(dek, u.Vault.ID(), compartmentID,
		r.PolicyGeneration, r.RecordGeneration, plain)
	clear(plain)
	if err != nil {
		return err
	}
	r.Record = Content{Nonce: nonce, Ciphertext: ciphertext}
	ownerFP := privateOwnerFingerprint(owner.Sig.PublicKey().Bytes())
	payload := crypto.Enc(crypto.U32(index), slot.Fingerprint)
	return appendPrivateEvent(r, compartmentID, now, PrivateEventRecipientEnrolled, payload, ownerFP, owner.Sig)
}

func (u *Unlocked) AddPrivateRecipientPublic(r *PrivateRecord, kemPublic, sigPublic []byte, index uint32, dek []byte) error {
	if r == nil || len(kemPublic) == 0 || len(sigPublic) == 0 {
		return ErrFormat
	}
	if err := r.validate(); err != nil {
		return err
	}
	compartmentID, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return err
	}
	for _, slot := range r.Slots {
		if slot.Index == index {
			return errors.New("vault: duplicate compartment recipient slot")
		}
	}
	pub, err := crypto.ParseKEMPublicKey(kemPublic)
	if err != nil {
		return err
	}
	if _, err := crypto.ParseMLDSAPublicKey(sigPublic); err != nil {
		return err
	}
	fingerprint := crypto.CompartmentFingerprint(u.Vault.ID(), compartmentID, kemPublic, sigPublic)
	ctx := crypto.CompartmentSlotContext{
		VaultID: u.Vault.ID(), CompartmentID: compartmentID,
		Generation: r.PolicyGeneration, Index: index, Fingerprint: fingerprint,
	}
	wrapped, err := crypto.WrapCompartmentDEK(pub, ctx, dek)
	if err != nil {
		return err
	}
	r.Slots = append(r.Slots, CompartmentSlot{
		Index: index, Fingerprint: fingerprint[:], KEMPublic: append(crypto.Bytes(nil), kemPublic...),
		SigPublic: append(crypto.Bytes(nil), sigPublic...), Wrapped: wrapped,
	})
	return r.validate()
}

// RevokePrivateRecipient rotates the compartment DEK and rewraps it to the
// owner and every remaining recipient. The current vault is changed only after
// every step has succeeded.
//
// Deprecated: the draft private-record API. New code uses the item layout (layoutv3.go and
// MigrateToItemLayout); this remains until the clients move over (TASK-089).
func (u *Unlocked) RevokePrivateRecipient(owner *crypto.OwnerKeys, now int64, compartmentID string, revokedIndex, expectedPolicyGeneration uint32) error {
	if err := u.checkOwner(owner); err != nil {
		return err
	}
	if now < 0 {
		return errors.New("vault: negative time")
	}
	if revokedIndex == 0 {
		return ErrFormat
	}

	recordIndex := -1
	var current *PrivateRecord
	for i := range u.Vault.PrivateRecords {
		if u.Vault.PrivateRecords[i].CompartmentID == compartmentID {
			recordIndex = i
			current = &u.Vault.PrivateRecords[i]
			break
		}
	}
	if current == nil {
		return ErrCompartmentNotFound
	}
	if current.PolicyGeneration != expectedPolicyGeneration {
		return ErrPrivatePolicyConflict
	}
	if err := current.validate(); err != nil {
		return err
	}

	plain, err := u.openPrivateCompartmentOwner(current)
	if err != nil {
		return err
	}
	defer clear(plain)
	oldDEK, err := u.OpenPrivateCompartmentOwnerDEK(owner, current)
	if err != nil {
		return err
	}
	defer clear(oldDEK)
	sealedPlain := plain
	if current.Version == "3" {
		compartment, err := parsePrivateCompartment(plain)
		if err != nil {
			return err
		}
		if compartment.Policy == nil {
			return fmt.Errorf("%w: missing format 3 private policy", ErrFormat)
		}
		compartment.Policy.PolicyGeneration = current.PolicyGeneration + 1
		for i := range compartment.Policy.Keys {
			key := &compartment.Policy.Keys[i]
			if key.Index == revokedIndex {
				retired := compartment.Policy.PolicyGeneration
				key.RetiredGeneration = &retired
			}
		}
		compID, err := compartmentIDBytes(compartmentID)
		if err != nil {
			return err
		}
		if err := signPrivatePolicy(owner, u.Vault.ID(), compID, compartment.Policy); err != nil {
			return err
		}
		sealedPlain, err = marshalPrivateCompartment(*compartment)
		if err != nil {
			return err
		}
		defer clear(sealedPlain)
	}

	found := false
	for _, slot := range current.Slots {
		if slot.Index == revokedIndex {
			found = true
			break
		}
	}
	if !found {
		return ErrFormat
	}

	next := *current
	next.Slots = make([]CompartmentSlot, 0, len(current.Slots)-1)
	next.RetiredSlots = slices.Clone(current.RetiredSlots)
	next.Audit = slices.Clone(current.Audit)
	next.OwnerWrap = PrivateOwnerWrap{
		Nonce:      append(crypto.Bytes(nil), current.OwnerWrap.Nonce...),
		Ciphertext: append(crypto.Bytes(nil), current.OwnerWrap.Ciphertext...),
	}
	next.Record = Content{
		Nonce:      append(crypto.Bytes(nil), current.Record.Nonce...),
		Ciphertext: append(crypto.Bytes(nil), current.Record.Ciphertext...),
	}

	next.PolicyGeneration++
	next.RecordGeneration++
	if next.PolicyGeneration == 0 || next.RecordGeneration == 0 {
		return errors.New("vault: compartment generation counter exhausted")
	}

	compID, err := compartmentIDBytes(compartmentID)
	if err != nil {
		return err
	}
	newDEK, err := crypto.NewSecret()
	if err != nil {
		return err
	}
	defer clear(newDEK)

	nonce, ciphertext, err := crypto.SealPrivateRecordWithDEK(newDEK, u.Vault.ID(), compID,
		next.PolicyGeneration, next.RecordGeneration, sealedPlain)
	if err != nil {
		return err
	}
	ownerNonce, ownerCiphertext, err := crypto.WrapCompartmentOwner(u.Secret, u.Vault.ID(), compID,
		next.PolicyGeneration, next.RecordGeneration, newDEK)
	if err != nil {
		return err
	}
	next.Record = Content{Nonce: nonce, Ciphertext: ciphertext}
	next.OwnerWrap = PrivateOwnerWrap{Nonce: ownerNonce, Ciphertext: ownerCiphertext}

	for _, slot := range current.Slots {
		if slot.Index == revokedIndex {
			next.RetiredSlots = append(next.RetiredSlots, CompartmentSlot{
				Index:       slot.Index,
				Fingerprint: append(crypto.Bytes(nil), slot.Fingerprint...),
				KEMPublic:   append(crypto.Bytes(nil), slot.KEMPublic...),
				SigPublic:   append(crypto.Bytes(nil), slot.SigPublic...),
				RetiredAt:   next.PolicyGeneration,
			})
			continue
		}
		pub, err := crypto.ParseKEMPublicKey(slot.KEMPublic)
		if err != nil {
			return err
		}
		fingerprint := crypto.CompartmentFingerprint(u.Vault.ID(), compID, slot.KEMPublic, slot.SigPublic)
		if !bytes.Equal(slot.Fingerprint, fingerprint[:]) {
			return ErrFormat
		}
		ctx := crypto.CompartmentSlotContext{
			VaultID: u.Vault.ID(), CompartmentID: compID,
			Generation: next.PolicyGeneration, Index: slot.Index, Fingerprint: fingerprint,
		}
		wrapped, err := crypto.WrapCompartmentDEK(pub, ctx, newDEK)
		if err != nil {
			return err
		}
		next.Slots = append(next.Slots, CompartmentSlot{
			Index:       slot.Index,
			Fingerprint: append(crypto.Bytes(nil), slot.Fingerprint...),
			KEMPublic:   append(crypto.Bytes(nil), slot.KEMPublic...),
			SigPublic:   append(crypto.Bytes(nil), slot.SigPublic...),
			Wrapped:     wrapped,
		})
	}

	ownerFP := privateOwnerFingerprint(owner.Sig.PublicKey().Bytes())
	payload := crypto.Enc(crypto.U32(revokedIndex))
	if err := appendPrivateEvent(&next, compID, now, PrivateEventRecipientRevoked, payload, ownerFP, owner.Sig); err != nil {
		return err
	}
	ownerHistory, err := u.Vault.ownerSigningHistory()
	if err != nil {
		return err
	}
	if err := next.VerifyOwners(u.Vault.ID(), ownerHistory); err != nil {
		return err
	}
	u.Vault.PrivateRecords[recordIndex] = next
	for i := range u.Contents.Manifest {
		if u.Contents.Manifest[i].CompartmentID == compartmentID {
			u.Contents.Manifest[i].PolicyGeneration = next.PolicyGeneration
			break
		}
	}
	return nil
}

// OpenPrivateCompartmentRecipient unwraps the DEK and opens only this record.
func (u *Unlocked) OpenPrivateCompartmentRecipient(keys *crypto.CompartmentKeys, r *PrivateRecord, index uint32) (*Compartment, error) {
	if u == nil || u.Vault == nil || keys == nil || r == nil {
		return nil, ErrFormat
	}
	if r.Version == "3" {
		switch {
		case len(u.scopedOwnerSigPin) != 0:
			if !bytes.Equal(u.scopedOwnerSigPin, u.Vault.Owner.SigPublic) {
				return nil, ErrWrongOwner
			}
			if _, err := u.Vault.Verify(nil); err != nil {
				return nil, fmt.Errorf("verify pinned vault: %w", err)
			}
		case len(u.Secret) != 0:
			if _, err := u.Vault.Verify(u.Secret); err != nil {
				return nil, fmt.Errorf("verify owner vault: %w", err)
			}
		default:
			return nil, fmt.Errorf("%w: format 3 scoped access requires an owner pin", ErrFormat)
		}
	}
	ownerHistory, err := u.Vault.ownerSigningHistory()
	if err != nil {
		return nil, err
	}
	if err := r.VerifyOwners(u.Vault.ID(), ownerHistory); err != nil {
		return nil, err
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	compartmentID, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return nil, err
	}
	var slot *CompartmentSlot
	for i := range r.Slots {
		if r.Slots[i].Index == index {
			slot = &r.Slots[i]
			break
		}
	}
	if slot == nil {
		return nil, ErrFormat
	}
	kemPublic := keys.KEM.PublicKey().Bytes()
	sigPublic := keys.Sig.PublicKey().Bytes()
	if !bytes.Equal(slot.KEMPublic, kemPublic) || !bytes.Equal(slot.SigPublic, sigPublic) {
		return nil, crypto.ErrShareAuth
	}
	var fingerprint [crypto.FingerprintSize]byte
	copy(fingerprint[:], slot.Fingerprint)
	ctx := crypto.CompartmentSlotContext{
		VaultID: u.Vault.ID(), CompartmentID: compartmentID,
		Generation: r.PolicyGeneration, Index: index, Fingerprint: fingerprint,
	}
	dek, err := crypto.UnwrapCompartmentDEK(keys.KEM, ctx, slot.Wrapped)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	plain, err := crypto.OpenPrivateRecordWithDEK(dek, u.Vault.ID(), compartmentID,
		r.PolicyGeneration, r.RecordGeneration, r.Record.Nonce, r.Record.Ciphertext)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	compartment, err := parsePrivateCompartment(plain)
	if err != nil {
		return nil, err
	}
	if err := u.validatePrivatePolicy(r, compartment, u.Vault.Owner.SigPublic); err != nil {
		return nil, err
	}
	return compartment, nil
}

func (u *Unlocked) checkOwner(owner *crypto.OwnerKeys) error {
	if owner == nil ||
		!bytes.Equal(owner.KEM.PublicKey().Bytes(), u.Vault.Owner.KEMPublic) ||
		!bytes.Equal(owner.Sig.PublicKey().Bytes(), u.Vault.Owner.SigPublic) {
		return ErrWrongOwner
	}
	return nil
}

func privatePolicyMessage(vaultID crypto.VaultID, compartmentID crypto.CompartmentID, policy *PrivatePolicy) []byte {
	fields := [][]byte{
		[]byte("foreversafe/v3/policy"), vaultID[:], compartmentID[:],
		crypto.U32(policy.PolicyGeneration), crypto.U32(policy.OwnerEpoch),
	}
	for _, key := range policy.Keys {
		retired := []byte{}
		if key.RetiredGeneration != nil {
			retired = crypto.U32(*key.RetiredGeneration)
		}
		fields = append(fields, crypto.Enc(
			crypto.U32(key.Index), key.Fingerprint, []byte(key.Name), []byte(key.Role),
			crypto.U32(key.AddedGeneration), retired,
		))
	}
	return crypto.Enc(fields...)
}

func signPrivatePolicy(owner *crypto.OwnerKeys, vaultID crypto.VaultID, compartmentID crypto.CompartmentID, policy *PrivatePolicy) error {
	message := privatePolicyMessage(vaultID, compartmentID, policy)
	signature, err := owner.Sig.Sign(nil, message, &mldsa.Options{Context: "foreversafe/v3/policy"})
	if err != nil {
		return err
	}
	policy.Signature = signature
	return nil
}

func (u *Unlocked) validatePrivatePolicy(r *PrivateRecord, c *Compartment, ownerSigPublic []byte) error {
	if c.Policy == nil {
		if u.Vault.Version == Phase3Version {
			return fmt.Errorf("%w: missing format 3 private policy", ErrFormat)
		}
		return nil
	}
	if c.Policy.PolicyGeneration != r.PolicyGeneration {
		return fmt.Errorf("%w: private policy generation mismatch", ErrFormat)
	}
	compartmentID, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return err
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), ownerSigPublic)
	if err != nil {
		return fmt.Errorf("%w: owner signing key", ErrFormat)
	}
	if err := mldsa.Verify(pub, privatePolicyMessage(u.Vault.ID(), compartmentID, c.Policy),
		c.Policy.Signature, &mldsa.Options{Context: "foreversafe/v3/policy"}); err != nil {
		return fmt.Errorf("%w: private policy signature", ErrFormat)
	}
	names := map[string]bool{}
	indices := map[uint32]bool{}
	for _, key := range c.Policy.Keys {
		if !validEnrolmentName(key.Name) {
			return fmt.Errorf("%w: invalid private policy key name", ErrFormat)
		}
		if strings.EqualFold(key.Name, "owner") {
			return fmt.Errorf("%w: reserved private policy key name", ErrFormat)
		}
		folded := strings.ToLower(key.Name)
		if names[folded] {
			return fmt.Errorf("%w: duplicate private policy key name", ErrFormat)
		}
		names[folded] = true
		if indices[key.Index] {
			return fmt.Errorf("%w: duplicate private policy key index", ErrFormat)
		}
		indices[key.Index] = true
		if key.Role != "write" {
			return fmt.Errorf("%w: invalid private policy role", ErrFormat)
		}
	}
	active := map[uint32]bool{}
	for _, key := range c.Policy.Keys {
		if key.RetiredGeneration == nil {
			active[key.Index] = true
		}
	}
	if len(active) != len(r.Slots) {
		return fmt.Errorf("%w: private policy active slot set mismatch", ErrFormat)
	}
	for _, slot := range r.Slots {
		if !active[slot.Index] {
			return fmt.Errorf("%w: private policy missing active slot", ErrFormat)
		}
	}
	for _, key := range c.Policy.Keys {
		if key.RetiredGeneration == nil {
			for _, slot := range r.Slots {
				if slot.Index == key.Index && !bytes.Equal(slot.Fingerprint, key.Fingerprint) {
					return fmt.Errorf("%w: private policy fingerprint mismatch", ErrFormat)
				}
			}
		}
	}
	return nil
}

// validateItemPolicyStatement checks the owner signature and exact policy
// membership of a format-3 sealed policy statement.
func validateItemPolicyStatement(vaultID crypto.VaultID, h *recordchain.Header,
	policy *PrivatePolicy, owners []recordchain.OwnerKey) error {
	if policy == nil {
		return fmt.Errorf("%w: missing private policy", ErrFormat)
	}
	if policy.PolicyGeneration != h.PolicyGeneration {
		return fmt.Errorf("%w: private policy generation mismatch", ErrFormat)
	}
	if policy.OwnerEpoch != h.OwnerEpoch {
		return fmt.Errorf("%w: private policy owner epoch mismatch", ErrFormat)
	}
	var ownerPub []byte
	for _, owner := range owners {
		if owner.Epoch == policy.OwnerEpoch {
			ownerPub = owner.SigPublic
			break
		}
	}
	if len(ownerPub) == 0 {
		return fmt.Errorf("%w: private policy owner epoch unavailable", ErrFormat)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), ownerPub)
	if err != nil {
		return fmt.Errorf("%w: owner signing key", ErrFormat)
	}
	compartmentID, err := compartmentIDBytes(recordchain.FormatUUID(h.CompartmentID))
	if err == nil {
		if err := mldsa.Verify(pub, privatePolicyMessage(vaultID, compartmentID, policy),
			policy.Signature, &mldsa.Options{Context: "foreversafe/v3/policy"}); err != nil {
			return fmt.Errorf("%w: private policy signature", ErrFormat)
		}
	} else {
		return err
	}

	names := map[string]bool{}
	indices := map[uint32]bool{}
	active := map[uint32]recordchain.CompartmentSlot{}
	retired := map[uint32]recordchain.CompartmentSlot{}
	for _, slot := range h.Slots {
		active[slot.Index] = slot
	}
	for _, slot := range h.RetiredSlots {
		retired[slot.Index] = slot
	}
	for _, key := range policy.Keys {
		if !validEnrolmentName(key.Name) {
			return fmt.Errorf("%w: invalid private policy key name", ErrFormat)
		}
		folded := strings.ToLower(key.Name)
		if names[folded] {
			return fmt.Errorf("%w: duplicate private policy key name", ErrFormat)
		}
		names[folded] = true
		if indices[key.Index] {
			return fmt.Errorf("%w: duplicate private policy key index", ErrFormat)
		}
		indices[key.Index] = true
		if key.Role != "write" {
			return fmt.Errorf("%w: invalid private policy role", ErrFormat)
		}
		if key.RetiredGeneration == nil {
			slot, ok := active[key.Index]
			if !ok || !bytes.Equal(slot.Fingerprint, key.Fingerprint) {
				return fmt.Errorf("%w: private policy active slot mismatch", ErrFormat)
			}
		} else {
			slot, ok := retired[key.Index]
			if !ok || !bytes.Equal(slot.Fingerprint, key.Fingerprint) ||
				slot.RetiredAt != *key.RetiredGeneration {
				return fmt.Errorf("%w: private policy retired slot mismatch", ErrFormat)
			}
		}
	}
	if len(indices) != len(h.Slots)+len(h.RetiredSlots) {
		return fmt.Errorf("%w: private policy slot set mismatch", ErrFormat)
	}
	for index := range active {
		if !indices[index] {
			return fmt.Errorf("%w: private policy missing active slot", ErrFormat)
		}
	}
	for index := range retired {
		if !indices[index] {
			return fmt.Errorf("%w: private policy missing retired slot", ErrFormat)
		}
	}
	return nil
}

func parseContents(data []byte) (*Contents, error) {
	var wire contentWire
	if err := strictjson.Unmarshal(data, &wire); err != nil {
		return nil, fmt.Errorf("%w: content: %v", ErrFormat, err)
	}
	c := &Contents{Contacts: wire.Contacts, Manifest: wire.PrivateRecords, AuditDetails: wire.AuditDetails}
	if wire.Version == "" || wire.Version == "1.0" {
		if len(wire.AuditDetails) != 0 || len(wire.Compartments) != 0 || len(wire.Items) == 0 {
			return nil, fmt.Errorf("%w: malformed flat content", ErrFormat)
		}
		if err := strictjson.Unmarshal(wire.Items, &c.Items); err != nil {
			return nil, fmt.Errorf("%w: flat items: %v", ErrFormat, err)
		}
		return c, nil
	}
	if (wire.Version != ContentVersion && wire.Version != AuditContentVersion) ||
		(wire.Version == ContentVersion && len(wire.AuditDetails) != 0) || len(wire.Items) != 0 || len(wire.Compartments) == 0 {
		return nil, fmt.Errorf("%w: unsupported or malformed content version %q", ErrFormat, wire.Version)
	}
	var compartments []compartmentWire
	if err := strictjson.Unmarshal(wire.Compartments, &compartments); err != nil {
		return nil, fmt.Errorf("%w: compartments: %v", ErrFormat, err)
	}
	if len(compartments) == 0 {
		return nil, fmt.Errorf("%w: no compartments", ErrFormat)
	}
	ids := map[string]bool{}
	names := map[string]bool{}
	c.Version = wire.Version
	for _, w := range compartments {
		if !validUUID(w.ID) || ids[w.ID] || validateName(w.Name) != nil || names[w.Name] || !utf8.ValidString(w.Description) || w.Items == nil {
			return nil, fmt.Errorf("%w: invalid compartment", ErrFormat)
		}
		ids[w.ID], names[w.Name] = true, true
		created, err := parseTimestamp(w.CreatedAt)
		if err != nil {
			return nil, err
		}
		compartment := Compartment{ID: w.ID, Name: w.Name, Description: w.Description, Created: created, Items: []Item{}}
		itemNames := map[string]bool{}
		for _, it := range w.Items {
			created, err := parseTimestamp(it.CreatedAt)
			if err != nil {
				return nil, err
			}
			modified, err := parseTimestamp(it.UpdatedAt)
			if err != nil {
				return nil, err
			}
			item := Item{ID: it.ID, Name: it.Key, Value: it.Value, Kind: it.Kind, MIME: it.MIME, Created: created, Modified: modified}
			value, err := item.Data()
			if err != nil || !validUUID(it.ID) || ids[it.ID] || itemNames[it.Key] ||
				(ItemInput{Kind: it.Kind, Name: it.Key, Value: value, MIME: it.MIME}).validate() != nil {
				return nil, fmt.Errorf("%w: invalid item", ErrFormat)
			}
			ids[it.ID], itemNames[it.Key] = true, true
			compartment.Items = append(compartment.Items, item)
		}
		c.Compartments = append(c.Compartments, compartment)
	}
	c.syncItems()
	return c, nil
}

func (c *Contents) compartment(id string) (*Compartment, error) {
	for i := range c.Compartments {
		if c.Compartments[i].ID == id {
			return &c.Compartments[i], nil
		}
	}
	return nil, ErrCompartmentNotFound
}

func (u *Unlocked) GetItemByName(name string) (*Item, error) {
	var found *Item
	for i := range u.Contents.Items {
		if u.Contents.Items[i].Name == name {
			if found != nil {
				return nil, ErrAmbiguousItem
			}
			found = &u.Contents.Items[i]
		}
	}
	if found == nil {
		return nil, ErrItemNotFound
	}
	return found, nil
}

func (u *Unlocked) compartmentForName(name string) (string, error) {
	var id string
	for _, compartment := range u.Contents.Compartments {
		if slices.ContainsFunc(compartment.Items, func(item Item) bool { return item.Name == name }) {
			if id != "" {
				return "", ErrAmbiguousItem
			}
			id = compartment.ID
		}
	}
	if id == "" {
		return "", ErrItemNotFound
	}
	return id, nil
}

func (u *Unlocked) PutItemIn(owner *crypto.OwnerKeys, now int64, id string, in ItemInput, replace bool) (Item, error) {
	if err := in.validate(); err != nil {
		return Item{}, err
	}
	var result Item
	err := u.update(owner, now, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		comp, err := c.compartment(id)
		if err != nil {
			return nil, nil, err
		}
		i := slices.IndexFunc(comp.Items, func(item Item) bool { return item.Name == in.Name })
		if i >= 0 {
			if !replace {
				return nil, nil, ErrItemExists
			}
			result = comp.Items[i]
			result.Kind, result.Value, result.MIME, result.Modified = in.Kind, in.encode(), in.MIME, now
			comp.Items[i] = result
			u.addAuditDetail(c, AuditDetail{Action: "item_updated", ItemID: result.ID, ItemName: result.Name, Kind: result.Kind, CompartmentID: comp.ID, CompartmentName: comp.Name})
			return nil, nil, nil
		}
		itemID, err := newItemID()
		if err != nil {
			return nil, nil, err
		}
		result = Item{ID: itemID, Kind: in.Kind, Name: in.Name, Value: in.encode(), MIME: in.MIME, Created: now, Modified: now}
		comp.Items = append(comp.Items, result)
		u.addAuditDetail(c, AuditDetail{Action: "item_created", ItemID: result.ID, ItemName: result.Name, Kind: result.Kind, CompartmentID: comp.ID, CompartmentName: comp.Name})
		return nil, nil, nil
	})
	return result, err
}

func (u *Unlocked) RemoveItemIn(owner *crypto.OwnerKeys, now int64, id, name string) error {
	return u.update(owner, now, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		comp, err := c.compartment(id)
		if err != nil {
			return nil, nil, err
		}
		i := slices.IndexFunc(comp.Items, func(item Item) bool { return item.Name == name })
		if i < 0 {
			return nil, nil, ErrItemNotFound
		}
		item := comp.Items[i]
		comp.Items = slices.Delete(comp.Items, i, i+1)
		u.addAuditDetail(c, AuditDetail{Action: "item_removed", ItemID: item.ID, ItemName: item.Name, Kind: item.Kind, CompartmentID: comp.ID, CompartmentName: comp.Name})
		return nil, nil, nil
	})
}

func (u *Unlocked) RenameItemIn(owner *crypto.OwnerKeys, now int64, id, oldName, newName string) error {
	if err := validateName(newName); err != nil {
		return err
	}
	if oldName == newName {
		return invalidItem("the new name is the same as the old one")
	}
	return u.update(owner, now, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		comp, err := c.compartment(id)
		if err != nil {
			return nil, nil, err
		}
		i := slices.IndexFunc(comp.Items, func(item Item) bool { return item.Name == oldName })
		if i < 0 {
			return nil, nil, ErrItemNotFound
		}
		if slices.ContainsFunc(comp.Items, func(item Item) bool { return item.Name == newName }) {
			return nil, nil, ErrItemExists
		}
		comp.Items[i].Name, comp.Items[i].Modified = newName, now
		item := comp.Items[i]
		u.addAuditDetail(c, AuditDetail{Action: "item_renamed", ItemID: item.ID, ItemName: item.Name, PreviousName: oldName, Kind: item.Kind, CompartmentID: comp.ID, CompartmentName: comp.Name})
		return nil, nil, nil
	})
}

// MigrateToV2 atomically marks legacy flat or 1.1 content as outer format 2
// after owner verification. Open compartments remain in the owner content;
// private records, when present, remain separate and preserved.
func (u *Unlocked) MigrateToV2(owner *crypto.OwnerKeys, now int64) error {
	if err := u.checkOwner(owner); err != nil {
		return err
	}

	/*
		// MigrateToV3 adds the owner-authenticated manifest after a successful owner
		// unlock. It never rewrites the stored bytes outside the normal signed update.
		func (u *Unlocked) MigrateToV3(owner *crypto.OwnerKeys, now int64) error {
			if err := u.checkOwner(owner); err != nil {
				return err
			}
			if now < 0 {
				return errors.New("vault: negative time")
			}
			if u.Vault.Version == Phase3Version {
				return nil
			}
			if u.Vault.Version < Phase2Version {
				if err := u.MigrateToV2(owner, now); err != nil {
					return err
				}
			}
			for i := range u.Vault.PrivateRecords {
				record := &u.Vault.PrivateRecords[i]
				compartment, err := u.OpenPrivateCompartmentOwner(owner, record)
				if err != nil {
					return err
				}
				policy := &PrivatePolicy{PolicyGeneration: record.PolicyGeneration, OwnerEpoch: 0, Keys: []PrivatePolicyKey{}}
				for _, slot := range record.Slots {
					policy.Keys = append(policy.Keys, PrivatePolicyKey{
						Index: slot.Index, Fingerprint: slices.Clone(slot.Fingerprint),
						Name: fmt.Sprintf("slot-%d", slot.Index), Role: "write",
						AddedGeneration: 1,
					})
				}
				for _, slot := range record.RetiredSlots {
					retired := slot.RetiredAt
					policy.Keys = append(policy.Keys, PrivatePolicyKey{
						Index: slot.Index, Fingerprint: slices.Clone(slot.Fingerprint),
						Name: fmt.Sprintf("slot-%d", slot.Index), Role: "write",
						AddedGeneration: 1, RetiredGeneration: &retired,
					})
				}
				compartmentID, err := compartmentIDBytes(record.CompartmentID)
				if err != nil {
					return err
				}
				if err := signPrivatePolicy(owner, u.Vault.ID(), compartmentID, policy); err != {
					return err
				}
				compartment.Policy = policy
				plain, err := marshalPrivateCompartment(*compartment)
				if err != nil {
					return err
				}
				dek, err := u.OpenPrivateCompartmentOwnerDEK(owner, record)
				if err != nil {
					clear(plain)
					return err
				}
				nonce, ciphertext, err := crypto.SealPrivateRecordWithDEK(dek, u.Vault.ID(), compartmentID,
					record.PolicyGeneration, record.RecordGeneration, plain)
				clear(plain)
				clear(dek)
				if err != nil {
					return err
				}
				record.Record = Content{Nonce: nonce, Ciphertext: ciphertext}
				record.Version = "3"
			}
			return u.update(owner, now, EventFormatMigrated, func(c *Contents) (func(*Vault), []byte, error) {
				c.Manifest = make([]ManifestEntry, 0, len(u.Vault.PrivateRecords))
				seen := map[string]bool{}
				for _, record := range u.Vault.PrivateRecords {
					if seen[record.CompartmentID] {
						return nil, nil, fmt.Errorf("%w: duplicate private record", ErrFormat)
					}
					seen[record.CompartmentID] = true
					c.Manifest = append(c.Manifest, ManifestEntry{
						CompartmentID: record.CompartmentID, PolicyGeneration: record.PolicyGeneration,
					})
				}
				return func(v *Vault) { v.Version = Phase3Version }, nil, nil
			})
		}
	*/
	if now < 0 {
		return errors.New("vault: negative time")
	}
	if u.Vault.Version == Phase2Version {
		return nil
	}
	if !u.Contents.IsCompartmentContent() {
		if err := u.MigrateCompartments(owner, now); err != nil {
			return err
		}
	}
	return u.update(owner, now, EventFormatMigrated, func(c *Contents) (func(*Vault), []byte, error) {
		return func(v *Vault) { v.Version = Phase2Version }, nil, nil
	})
}

// MigrateToV3 adds the owner-authenticated manifest after a successful owner unlock.
//
// Deprecated: the draft private-record API. New code uses the item layout (layoutv3.go and
// MigrateToItemLayout); this remains until the clients move over (TASK-089).
func (u *Unlocked) MigrateToV3(owner *crypto.OwnerKeys, now int64) error {
	if err := u.checkOwner(owner); err != nil {
		return err
	}
	if now < 0 {
		return errors.New("vault: negative time")
	}
	if u.Vault.Version == Phase3Version {
		return nil
	}
	v := *u.Vault
	v.PrivateRecords = make([]PrivateRecord, len(u.Vault.PrivateRecords))
	for i := range u.Vault.PrivateRecords {
		v.PrivateRecords[i] = *clonePrivateRecord(&u.Vault.PrivateRecords[i])
	}
	working := &Unlocked{Vault: &v, Secret: u.Secret, Contents: u.Contents.clone()}
	if err := working.migrateToV3(owner, now); err != nil {
		return err
	}
	u.Vault, u.Contents = working.Vault, working.Contents
	return nil
}

func (u *Unlocked) migrateToV3(owner *crypto.OwnerKeys, now int64) error {
	if u.Vault.Version < Phase2Version {
		if err := u.MigrateToV2(owner, now); err != nil {
			return err
		}
	}
	for i := range u.Vault.PrivateRecords {
		record := &u.Vault.PrivateRecords[i]
		compartment, err := u.OpenPrivateCompartmentOwner(owner, record)
		if err != nil {
			return err
		}
		policy := &PrivatePolicy{
			PolicyGeneration: record.PolicyGeneration,
			OwnerEpoch:       0,
			Keys:             []PrivatePolicyKey{},
		}
		for _, slot := range record.Slots {
			policy.Keys = append(policy.Keys, PrivatePolicyKey{
				Index: slot.Index, Fingerprint: slices.Clone(slot.Fingerprint),
				Name: fmt.Sprintf("slot-%d", slot.Index), Role: "write",
				AddedGeneration: 1,
			})
		}
		for _, slot := range record.RetiredSlots {
			retired := slot.RetiredAt
			policy.Keys = append(policy.Keys, PrivatePolicyKey{
				Index: slot.Index, Fingerprint: slices.Clone(slot.Fingerprint),
				Name: fmt.Sprintf("slot-%d", slot.Index), Role: "write",
				AddedGeneration: 1, RetiredGeneration: &retired,
			})
		}
		compartmentID, err := compartmentIDBytes(record.CompartmentID)
		if err != nil {
			return err
		}
		if err := signPrivatePolicy(owner, u.Vault.ID(), compartmentID, policy); err != nil {
			return err
		}
		compartment.Policy = policy
		plain, err := marshalPrivateCompartment(*compartment)
		if err != nil {
			return err
		}
		dek, err := u.OpenPrivateCompartmentOwnerDEK(owner, record)
		if err != nil {
			clear(plain)
			return err
		}
		nonce, ciphertext, err := crypto.SealPrivateRecordWithDEK(dek, u.Vault.ID(), compartmentID,
			record.PolicyGeneration, record.RecordGeneration, plain)
		clear(plain)
		clear(dek)
		if err != nil {
			return err
		}
		record.Record = Content{Nonce: nonce, Ciphertext: ciphertext}
		record.Version = "3"
		ownerFP := privateOwnerFingerprint(owner.Sig.PublicKey().Bytes())
		for _, slot := range record.Slots {
			found := false
			for _, event := range record.Audit {
				if event.Type == PrivateEventRecipientEnrolled {
					fields, decodeErr := crypto.Dec(event.Payload)
					if decodeErr == nil && len(fields) == 2 &&
						len(fields[0]) == 4 && binary.BigEndian.Uint32(fields[0]) == slot.Index {
						found = true
					}
				}
			}
			if found {
				continue
			}
			payload := crypto.Enc(crypto.U32(slot.Index), slot.Fingerprint)
			if err := appendPrivateEvent(record, compartmentID, now, PrivateEventRecipientEnrolled,
				payload, ownerFP, owner.Sig); err != nil {
				return err
			}
		}
		if err := record.validate(); err != nil {
			return err
		}
	}
	return u.update(owner, now, EventFormatMigrated, func(c *Contents) (func(*Vault), []byte, error) {
		c.Manifest = make([]ManifestEntry, 0, len(u.Vault.PrivateRecords))
		seen := map[string]bool{}
		for _, record := range u.Vault.PrivateRecords {
			if seen[record.CompartmentID] {
				return nil, nil, fmt.Errorf("%w: duplicate private record", ErrFormat)
			}
			seen[record.CompartmentID] = true
			c.Manifest = append(c.Manifest, ManifestEntry{
				CompartmentID: record.CompartmentID, PolicyGeneration: record.PolicyGeneration,
			})
		}
		return func(v *Vault) { v.Version = Phase3Version }, nil, nil
	})
}

func (u *Unlocked) MigrateCompartments(owner *crypto.OwnerKeys, now int64) error {
	if u.Contents.IsCompartmentContent() {
		return nil
	}
	return u.update(owner, now, EventCompartmentCreated, func(c *Contents) (func(*Vault), []byte, error) {
		id, err := newItemID()
		if err != nil {
			return nil, nil, err
		}
		c.Version = ContentVersion
		c.Compartments = []Compartment{{ID: id, Name: "personal", Description: "Default personal compartment", Created: now, Items: slices.Clone(c.Items)}}
		return nil, crypto.Enc([]byte(id)), nil
	})
}

// Deprecated: the draft private-record API. New code uses the item layout (layoutv3.go and
// MigrateToItemLayout); this remains until the clients move over (TASK-089).
func (u *Unlocked) CreatePrivateCompartment(owner *crypto.OwnerKeys, now int64, name, description string) (Compartment, error) {
	if err := validateName(name); err != nil {
		return Compartment{}, err
	}
	if !utf8.ValidString(description) || len(description) > 1024 {
		return Compartment{}, errors.New("vault: invalid compartment description")
	}
	var result Compartment
	var record *PrivateRecord
	err := u.update(owner, now, EventCompartmentCreated, func(c *Contents) (func(*Vault), []byte, error) {
		if !c.IsCompartmentContent() {
			return nil, nil, fmt.Errorf("%w: migrate content first", ErrFormat)
		}
		for _, comp := range c.Compartments {
			if comp.Name == name {
				return nil, nil, ErrCompartmentExists
			}
		}
		id, err := newItemID()
		if err != nil {
			return nil, nil, err
		}
		result = Compartment{ID: id, Name: name, Description: description, Created: now, Items: []Item{}}
		c.Compartments = append(c.Compartments, result)
		record, err = u.SealPrivateCompartment(owner, now, result)
		if err != nil {
			return nil, nil, err
		}
		u.addAuditDetail(c, AuditDetail{Action: "compartment_created", CompartmentID: id, CompartmentName: name})
		return func(v *Vault) {
			v.PrivateRecords = append(v.PrivateRecords, *record)
		}, crypto.Enc([]byte(id)), nil
	})
	return result, err
}

func (u *Unlocked) CreateCompartment(owner *crypto.OwnerKeys, now int64, name, description string) (Compartment, error) {
	if err := validateName(name); err != nil {
		return Compartment{}, err
	}
	if !utf8.ValidString(description) || len(description) > 1024 {
		return Compartment{}, errors.New("vault: invalid compartment description")
	}
	var result Compartment
	err := u.update(owner, now, EventCompartmentCreated, func(c *Contents) (func(*Vault), []byte, error) {
		if !c.IsCompartmentContent() {
			return nil, nil, fmt.Errorf("%w: migrate content first", ErrFormat)
		}
		for _, comp := range c.Compartments {
			if comp.Name == name {
				return nil, nil, ErrCompartmentExists
			}
		}
		id, err := newItemID()
		if err != nil {
			return nil, nil, err
		}
		result = Compartment{ID: id, Name: name, Description: description, Created: now, Items: []Item{}}
		c.Compartments = append(c.Compartments, result)
		u.addAuditDetail(c, AuditDetail{Action: "compartment_created", CompartmentID: id, CompartmentName: name})
		return nil, crypto.Enc([]byte(id)), nil
	})
	return result, err
}

func (u *Unlocked) RenameCompartment(owner *crypto.OwnerKeys, now int64, id, name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	return u.update(owner, now, EventCompartmentRenamed, func(c *Contents) (func(*Vault), []byte, error) {
		comp, err := c.compartment(id)
		if err != nil {
			return nil, nil, err
		}
		for _, other := range c.Compartments {
			if other.Name == name {
				return nil, nil, ErrCompartmentExists
			}
		}
		previousName := comp.Name
		comp.Name = name
		u.addAuditDetail(c, AuditDetail{Action: "compartment_renamed", CompartmentID: id, CompartmentName: name, PreviousName: previousName})
		for i := range u.Vault.PrivateRecords {
			if u.Vault.PrivateRecords[i].CompartmentID == id {
				nextRecord := clonePrivateRecord(&u.Vault.PrivateRecords[i])
				private, err := u.OpenPrivateCompartmentOwner(owner, nextRecord)
				if err != nil {
					return nil, nil, err
				}
				private.Name = name
				if err := u.resealPrivateAsOwner(owner, now, nextRecord, private,
					PrivateEventCompartmentRenamed, crypto.Enc([]byte(id))); err != nil {
					return nil, nil, err
				}
				recordIndex := i
				return func(v *Vault) {
					v.PrivateRecords = slices.Clone(v.PrivateRecords)
					v.PrivateRecords[recordIndex] = *nextRecord
				}, crypto.Enc([]byte(id)), nil
			}
		}
		return nil, crypto.Enc([]byte(id)), nil
	})
}

func (u *Unlocked) MoveItem(owner *crypto.OwnerKeys, now int64, fromID, toID, name string) error {
	return u.update(owner, now, EventItemMoved, func(c *Contents) (func(*Vault), []byte, error) {
		from, err := c.compartment(fromID)
		if err != nil {
			return nil, nil, err
		}
		to, err := c.compartment(toID)
		if err != nil {
			return nil, nil, err
		}
		if fromID == toID {
			return nil, nil, invalidItem("source and destination are the same")
		}
		i := slices.IndexFunc(from.Items, func(item Item) bool { return item.Name == name })
		if i < 0 {
			return nil, nil, ErrItemNotFound
		}
		if slices.ContainsFunc(to.Items, func(item Item) bool { return item.Name == name }) {
			return nil, nil, ErrItemExists
		}
		item := from.Items[i]
		to.Items = append(to.Items, item)
		from.Items = slices.Delete(from.Items, i, i+1)
		u.addAuditDetail(c, AuditDetail{Action: "item_moved", ItemID: item.ID, ItemName: item.Name, Kind: item.Kind, CompartmentID: from.ID, CompartmentName: from.Name, DestinationID: to.ID, DestinationName: to.Name})
		return nil, crypto.Enc([]byte(fromID), []byte(toID)), nil
	})
}
