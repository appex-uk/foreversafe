package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

const (
	FormatName    = recordchain.RootFormat
	Version       = recordchain.RootVersion1
	Phase2Version = recordchain.RootVersion2
	Phase3Version = recordchain.RootVersion3
	// MaxFileSize bounds a vault file (docs/format.md section 2).
	MaxFileSize = 64 << 20

	sigPublicSize = recordchain.RootSigPublicSize
	ownerWrapSize = recordchain.RootOwnerWrapSize
	shareWrapSize = recordchain.RootShareWrapSize
)

// Failures from parsing and opening vaults.
var (
	ErrFormat       = errors.New("vault: invalid vault file")
	ErrWrongOwner   = errors.New("vault: key file does not belong to this vault")
	ErrInconsistent = errors.New("vault: recovery data and content disagree")
)

// Vault is the portable `.fsv` file (docs/format.md section 4).
type Vault struct {
	Format         string          `json:"format"`
	Version        int             `json:"version"`
	VaultID        crypto.Bytes    `json:"vault_id"`
	Created        int64           `json:"created"`
	Owner          Owner           `json:"owner"`
	Recovery       Recovery        `json:"recovery"`
	Content        Content         `json:"content"`
	PrivateRecords []PrivateRecord `json:"private_records,omitempty"`
	// Compartments holds the private compartments of the item layout (docs/format.md 15.6).
	// A vault has this or the draft private records, not both.
	Compartments []CompartmentFile `json:"compartments,omitempty"`
	Audit        []Event           `json:"audit"`
}

// Owner holds the current owner public keys and S wrapped to the owner.
type Owner = recordchain.RootOwner

// Recovery is the Shamir policy and each contact's wrapped share.
type Recovery = recordchain.RootRecovery

// Share is one contact's slot. Names and public keys stay in the content.
type Share = recordchain.RootShare

// Content is the sealed vault body.
type Content = recordchain.Content

// ID returns the vault id as a fixed-size value.
func (v *Vault) ID() crypto.VaultID {
	var id crypto.VaultID
	copy(id[:], v.VaultID)
	return id
}

// ContentSHA256 is SHA-256 of enc(nonce, ciphertext), the value every audit
// event records.
func (v *Vault) ContentSHA256() [sha256.Size]byte {
	return sha256.Sum256(crypto.Enc(v.Content.Nonce, v.Content.Ciphertext))
}

// Marshal returns the file bytes: indented JSON with a trailing newline.
func (v *Vault) Marshal() ([]byte, error) {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Parse strictly parses a vault file and checks its structure (verification
// level 1). It does not check signatures; see Verify.
func Parse(data []byte) (*Vault, error) {
	if len(data) > MaxV3FileSize {
		return nil, fmt.Errorf("%w: file exceeds %d bytes", ErrFormat, MaxV3FileSize)
	}
	var v Vault
	if err := strictjson.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if v.Version != Phase3Version && len(data) > MaxFileSize {
		return nil, fmt.Errorf("%w: file exceeds %d bytes", ErrFormat, MaxFileSize)
	}
	if err := v.validate(); err != nil {
		return nil, err
	}
	return &v, nil
}

func (v *Vault) validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, a...))
	}
	if v.Format != FormatName || (v.Version != Version && v.Version != Phase2Version && v.Version != Phase3Version) {
		return bad("unsupported format %q version %d", v.Format, v.Version)
	}
	if len(v.VaultID) != crypto.VaultIDSize {
		return bad("vault_id must be %d bytes", crypto.VaultIDSize)
	}
	if v.Created < 0 {
		return bad("negative creation time")
	}
	if err := v.Owner.Validate(); err != nil {
		return bad("%v", err)
	}
	if err := v.Recovery.Validate(); err != nil {
		return bad("%v", err)
	}
	if err := recordchain.ValidateRootContent(v.Content); err != nil {
		return bad("%v", err)
	}
	if len(v.Audit) == 0 {
		return bad("audit chain is empty")
	}
	privateIDs := map[string]bool{}
	for i := range v.PrivateRecords {
		if privateIDs[v.PrivateRecords[i].CompartmentID] {
			return bad("duplicate private compartment record %q", v.PrivateRecords[i].CompartmentID)
		}
		privateIDs[v.PrivateRecords[i].CompartmentID] = true
		if err := v.PrivateRecords[i].validate(); err != nil {
			return bad("private record %d: %v", i, err)
		}
		compID, err := compartmentIDBytes(v.PrivateRecords[i].CompartmentID)
		if err != nil {
			return bad("private record %d: %v", i, err)
		}
		for _, slot := range v.PrivateRecords[i].Slots {
			fingerprint := crypto.CompartmentFingerprint(v.ID(), compID, slot.KEMPublic, slot.SigPublic)
			if !bytes.Equal(slot.Fingerprint, fingerprint[:]) {
				return bad("private record %d slot fingerprint mismatch", i)
			}
		}
		for _, slot := range v.PrivateRecords[i].RetiredSlots {
			fingerprint := crypto.CompartmentFingerprint(v.ID(), compID, slot.KEMPublic, slot.SigPublic)
			if !bytes.Equal(slot.Fingerprint, fingerprint[:]) {
				return bad("private record %d retired slot fingerprint mismatch", i)
			}
		}
	}
	if len(v.Compartments) != 0 {
		if v.Version != Phase3Version || len(v.PrivateRecords) != 0 {
			return bad("the item layout needs version %d and no draft private records", Phase3Version)
		}
		seen := map[string]bool{}
		for i := range v.Compartments {
			if err := v.Compartments[i].validate(v.ID()); err != nil {
				return err
			}
			id := v.Compartments[i].ID()
			if seen[id] {
				return bad("%v %q", errDuplicateCompartment, id)
			}
			seen[id] = true
		}
	}
	return nil
}

// Verify checks the audit chain against the vault's current owner key and
// stored content, and that the policy it records matches the recovery block.
// With a non-nil secret it also checks owner-replacement proofs.
func (v *Vault) ownerSigningHistory() ([][]byte, error) {
	history := [][]byte{}
	for _, event := range v.Audit {
		fields, err := crypto.Dec(event.Payload)
		if err != nil {
			return nil, fmt.Errorf("%w: private owner history: %v", ErrFormat, err)
		}
		switch event.Type {
		case EventVaultCreated:
			if len(fields) >= 4 {
				history = append(history, fields[3])
			}
		case EventOwnerReplaced:
			if len(fields) >= 1 {
				history = append(history, fields[0])
			}
		}
	}
	return history, nil
}

func (v *Vault) Verify(secret []byte) (*Report, error) {
	rep, err := Verify(v.ID(), v.Audit, VerifyOptions{
		OwnerSigPublic: v.Owner.SigPublic,
		ContentSHA256:  v.ContentSHA256(),
		Secret:         secret,
	})
	if err != nil {
		return nil, err
	}
	r := v.Recovery
	if rep.Threshold != r.Threshold || rep.Total != r.Total || rep.ShareSet != r.ShareSet {
		return nil, fmt.Errorf("%w: audit chain records %d-of-%d set %d, file says %d-of-%d set %d",
			ErrInconsistent, rep.Threshold, rep.Total, rep.ShareSet, r.Threshold, r.Total, r.ShareSet)
	}
	ownerHistory, err := v.ownerSigningHistory()
	if err != nil {
		return nil, err
	}
	for i := range v.PrivateRecords {
		if err := v.PrivateRecords[i].VerifyOwners(v.ID(), ownerHistory); err != nil {
			return nil, fmt.Errorf("%w: private record %d: %v", ErrFormat, i, err)
		}
	}
	if err := v.verifyCompartments(ownerHistory); err != nil {
		return nil, err
	}
	return rep, nil
}

// verifyCompartments is the public-level check of the item layout: each header's owner
// policy chain against the owner key history, and each item event's structure, body hash,
// signer authority at its own generation and signature. It cannot decrypt, so freshness
// against the cutover lists is checked when the owner or a recipient opens the compartment.
func (v *Vault) verifyCompartments(ownerHistory [][]byte) error {
	for i := range v.Compartments {
		f := &v.Compartments[i]
		auth, err := f.Header.Authority(ownerKeys(ownerHistory), uint32(len(ownerHistory)-1))
		if err != nil {
			return fmt.Errorf("%w: compartment %d: %v", ErrFormat, i, err)
		}
		for _, list := range [][]*recordchain.ItemEvent{f.Items, f.History} {
			for _, e := range list {
				if err := auth.VerifyEvent(e); err != nil {
					return fmt.Errorf("%w: compartment %d item %x seq %d: %v", ErrFormat, i, e.ItemID[:4], e.Seq, err)
				}
			}
		}
	}
	return nil
}

// Contact is a recovery contact. It lives only in the encrypted content.
type Contact struct {
	Index       uint8        `json:"index"`
	Label       string       `json:"label"`
	Fingerprint crypto.Bytes `json:"fingerprint"`
	KEMPublic   crypto.Bytes `json:"kem_public"`
}

// Item is one stored secret, note or document.
type Item struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Created  int64  `json:"created"`
	Modified int64  `json:"modified"`
	Value    string `json:"value"`
	MIME     string `json:"mime,omitempty"`
}

// Contents is the decrypted vault body.
type Contents struct {
	Contacts     []Contact
	Items        []Item
	Version      string
	Compartments []Compartment
	Manifest     []ManifestEntry
	AuditDetails []AuditDetail
}

// AuditDetail contains encrypted, non-value metadata for an owner-signed root event.
type AuditDetail struct {
	Seq             uint64 `json:"seq"`
	Action          string `json:"action"`
	ItemID          string `json:"item_id,omitempty"`
	ItemName        string `json:"item_name,omitempty"`
	Kind            string `json:"kind,omitempty"`
	CompartmentID   string `json:"compartment_id"`
	CompartmentName string `json:"compartment_name"`
	PreviousName    string `json:"previous_name,omitempty"`
	DestinationID   string `json:"destination_id,omitempty"`
	DestinationName string `json:"destination_name,omitempty"`
}

type ManifestEntry struct {
	CompartmentID    string `json:"compartment_id"`
	PolicyGeneration uint32 `json:"policy_generation"`
}

// Unlocked is a vault opened with S. Close it when done.
type Unlocked struct {
	Vault             *Vault
	Secret            []byte
	Contents          *Contents
	scopedOwnerSigPin []byte
}

// Close zeroises S on a best-effort basis.
func (u *Unlocked) Close() { clear(u.Secret) }

// Open unlocks a vault with the owner key file's keys.
func Open(v *Vault, owner *crypto.OwnerKeys) (*Unlocked, error) {
	if !bytes.Equal(owner.KEM.PublicKey().Bytes(), v.Owner.KEMPublic) ||
		!bytes.Equal(owner.Sig.PublicKey().Bytes(), v.Owner.SigPublic) {
		return nil, ErrWrongOwner
	}
	secret, err := crypto.UnwrapOwner(owner.KEM, v.ID(), v.Owner.Wrap)
	if err != nil {
		return nil, err
	}
	u, err := OpenWithSecret(v, secret)
	if err != nil {
		clear(secret)
		return nil, err
	}
	return u, nil
}

// OpenWithSecret unlocks a vault with S, for example after recovery. The audit
// chain is verified at the secret-holder level.
func OpenWithSecret(v *Vault, secret []byte) (*Unlocked, error) {
	if _, err := v.Verify(secret); err != nil {
		return nil, err
	}
	plain, err := crypto.OpenContent(secret, v.ID(), v.Content.Nonce, v.Content.Ciphertext)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	c, err := parseContents(plain)
	if err != nil {
		return nil, err
	}
	if err := c.verifyAuditDetails(v.Audit); err != nil {
		return nil, err
	}
	if v.Version == Phase3Version {
		manifest := map[string]uint32{}
		for _, entry := range c.Manifest {
			if !validUUID(entry.CompartmentID) {
				return nil, fmt.Errorf("%w: invalid manifest compartment id", ErrInconsistent)
			}
			if _, exists := manifest[entry.CompartmentID]; exists {
				return nil, fmt.Errorf("%w: duplicate manifest compartment %s", ErrInconsistent, entry.CompartmentID)
			}
			manifest[entry.CompartmentID] = entry.PolicyGeneration
		}
		for _, record := range v.PrivateRecords {
			generation, exists := manifest[record.CompartmentID]
			if !exists {
				return nil, fmt.Errorf("%w: private record missing from manifest %s", ErrInconsistent, record.CompartmentID)
			}
			if generation != record.PolicyGeneration {
				return nil, fmt.Errorf("%w: manifest generation mismatch for %s", ErrInconsistent, record.CompartmentID)
			}
			delete(manifest, record.CompartmentID)
		}
		for i := range v.Compartments {
			id, generation := v.Compartments[i].ID(), v.Compartments[i].Header.PolicyGeneration
			want, exists := manifest[id]
			if !exists {
				return nil, fmt.Errorf("%w: compartment missing from manifest %s", ErrInconsistent, id)
			}
			if want != generation {
				return nil, fmt.Errorf("%w: manifest generation mismatch for %s", ErrInconsistent, id)
			}
			delete(manifest, id)
		}
		if len(manifest) != 0 {
			return nil, fmt.Errorf("%w: manifest contains missing private record", ErrInconsistent)
		}
	}
	if len(c.Contacts) != len(v.Recovery.Shares) {
		return nil, fmt.Errorf("%w: %d contacts for %d shares", ErrInconsistent, len(c.Contacts), len(v.Recovery.Shares))
	}
	for i, ct := range c.Contacts {
		sh := v.Recovery.Shares[i]
		pub, err := crypto.ParseKEMPublicKey(ct.KEMPublic)
		if err != nil {
			return nil, fmt.Errorf("%w: contact %d key: %v", ErrInconsistent, ct.Index, err)
		}
		fp := crypto.Fingerprint(pub)
		if ct.Index != sh.Index || !bytes.Equal(ct.Fingerprint, sh.Fingerprint) || !bytes.Equal(fp[:], sh.Fingerprint) {
			return nil, fmt.Errorf("%w: contact %d does not match its share slot", ErrInconsistent, ct.Index)
		}
	}
	return &Unlocked{Vault: v, Secret: secret, Contents: c}, nil
}
