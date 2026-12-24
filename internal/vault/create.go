package vault

import (
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"unicode/utf8"

	"github.com/appexuk/foreversafe/internal/crypto"
)

// MaxLabelLength bounds a contact label in bytes.
const MaxLabelLength = 128

// ContactInput is a recovery contact supplied at creation.
type ContactInput struct {
	Label     string
	KEMPublic []byte
}

// CreateParams describes a new vault. Contacts become shares 1..n in order.
type CreateParams struct {
	Owner                  *crypto.OwnerKeys
	Threshold              int
	Contacts               []ContactInput
	Now                    int64
	RiskAcknowledged       bool
	RiskTextVersion        uint32
	RiskRecoveryConfigured bool
}

// buildRecovery validates the contacts, splits S among them and wraps each
// share to its contact for the given share set. Contacts become slots 1..n in
// order. Share material is zeroised before returning.
func buildRecovery(id crypto.VaultID, secret []byte, shareSet uint32, k int, inputs []ContactInput) (Recovery, []Contact, error) {
	n := len(inputs)
	if k < 2 || n < k || n > crypto.MaxShares {
		return Recovery{}, nil, fmt.Errorf("vault: need 2 <= threshold <= contacts <= %d (got %d of %d)", crypto.MaxShares, k, n)
	}
	pubs := make([]hpke.PublicKey, n)
	contacts := make([]Contact, n)
	seen := map[[crypto.FingerprintSize]byte]string{}
	for i, c := range inputs {
		if c.Label == "" || len(c.Label) > MaxLabelLength || !utf8.ValidString(c.Label) {
			return Recovery{}, nil, fmt.Errorf("vault: contact %d needs a label of 1-%d bytes of UTF-8", i+1, MaxLabelLength)
		}
		pub, err := crypto.ParseKEMPublicKey(c.KEMPublic)
		if err != nil {
			return Recovery{}, nil, fmt.Errorf("vault: contact %q has an invalid public key: %w", c.Label, err)
		}
		fp := crypto.Fingerprint(pub)
		if other, dup := seen[fp]; dup {
			return Recovery{}, nil, fmt.Errorf("vault: contacts %q and %q share a public key", other, c.Label)
		}
		seen[fp] = c.Label
		pubs[i] = pub
		contacts[i] = Contact{Index: uint8(i + 1), Label: c.Label, Fingerprint: fp[:], KEMPublic: c.KEMPublic}
	}

	shares, err := crypto.SplitSecret(secret, n, k)
	if err != nil {
		return Recovery{}, nil, err
	}
	defer func() {
		for _, sh := range shares {
			clear(sh)
		}
	}()
	rec := Recovery{Threshold: uint8(k), Total: uint8(n), ShareSet: shareSet, Shares: make([]Share, n)}
	for i, share := range shares {
		wrapped, err := crypto.WrapShare(pubs[i], crypto.ShareContext{
			VaultID: id, ShareSet: shareSet, Index: uint8(i + 1), Threshold: uint8(k), Total: uint8(n),
		}, share)
		if err != nil {
			return Recovery{}, nil, err
		}
		rec.Shares[i] = Share{Index: uint8(i + 1), Fingerprint: contacts[i].Fingerprint, Wrapped: wrapped}
	}
	return rec, contacts, nil
}

// Create builds a new vault: a fresh S, a Shamir split wrapped to each
// contact, S wrapped to the owner, sealed content and a signed vault_created
// event. The result is returned unlocked; S exists only in memory.
func Create(p CreateParams) (*Unlocked, error) {
	if p.Now < 0 {
		return nil, fmt.Errorf("vault: negative time")
	}
	id, err := crypto.NewVaultID()
	if err != nil {
		return nil, err
	}
	secret, err := crypto.NewSecret()
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			clear(secret)
		}
	}()

	const shareSet = 1
	rec := Recovery{ShareSet: shareSet, Shares: []Share{}}
	var contacts []Contact
	if p.Threshold != 0 || len(p.Contacts) != 0 {
		rec, contacts, err = buildRecovery(id, secret, shareSet, p.Threshold, p.Contacts)
		if err != nil {
			return nil, err
		}
	}
	ownerWrap, err := crypto.WrapOwner(p.Owner.KEM.PublicKey(), id, secret)
	if err != nil {
		return nil, err
	}

	compartmentID, err := newItemID()
	if err != nil {
		return nil, err
	}
	contents := &Contents{Contacts: contacts, Version: ContentVersion, Compartments: []Compartment{{
		ID: compartmentID, Name: "personal", Description: "Default personal compartment", Created: p.Now, Items: []Item{},
	}}}
	plain, err := contents.marshal()
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	nonce, ciphertext, err := crypto.SealContent(secret, id, plain)
	if err != nil {
		return nil, err
	}

	sigPub := p.Owner.Sig.PublicKey().Bytes()
	v := &Vault{
		Format:   FormatName,
		Version:  Version,
		VaultID:  id[:],
		Created:  p.Now,
		Owner:    Owner{KEMPublic: p.Owner.KEM.PublicKey().Bytes(), SigPublic: sigPub, Wrap: ownerWrap},
		Recovery: rec,
		Content:  Content{Nonce: nonce, Ciphertext: ciphertext},
	}
	hash := sha256.Sum256(crypto.Enc(nonce, ciphertext))
	v.Audit, err = Append(nil, id, EventVaultCreated, p.Now, hash,
		crypto.Enc(crypto.U8(rec.Threshold), crypto.U8(rec.Total), crypto.U32(shareSet), sigPub, []byte(compartmentID)), p.Owner.Sig)
	if err != nil {
		return nil, err
	}
	if p.RiskAcknowledged {
		v.Audit, err = Append(v.Audit, id, EventRiskAcknowledged, p.Now, hash,
			RiskAcknowledgedPayload(p.RiskTextVersion, p.RiskRecoveryConfigured), p.Owner.Sig)
		if err != nil {
			return nil, err
		}
	}
	ok = true
	return &Unlocked{Vault: v, Secret: secret, Contents: contents}, nil
}

// ContactInputs returns the current contacts in slot order, ready to be passed
// back to Reconfigure.
func (u *Unlocked) ContactInputs() []ContactInput {
	out := make([]ContactInput, len(u.Contents.Contacts))
	for i, c := range u.Contents.Contacts {
		out[i] = ContactInput{Label: c.Label, KEMPublic: c.KEMPublic}
	}
	return out
}

// Reconfigure re-splits S among the given contacts with a new threshold under
// share_set+1, rewraps every share, updates the contact directory (so the
// content is resealed with a fresh nonce) and appends a signed
// recovery_reconfigured event. S, the items and the owner wrap are unchanged.
//
// This does not revoke anything: shares of earlier sets, combined with an
// earlier copy of the file, still recover the same S.
func (u *Unlocked) Reconfigure(owner *crypto.OwnerKeys, now int64, threshold int, contacts []ContactInput) error {
	v := u.Vault
	if v.Recovery.ShareSet == math.MaxUint32 {
		return errors.New("vault: share set counter exhausted")
	}
	shareSet := v.Recovery.ShareSet + 1
	var rec Recovery
	err := u.update(owner, now, EventRecoveryReconfigured, func(c *Contents) (nv func(*Vault), payload []byte, err error) {
		var dir []Contact
		if threshold == 0 && len(contacts) == 0 {
			rec = Recovery{ShareSet: shareSet, Shares: []Share{}}
			dir = []Contact{}
		} else {
			rec, dir, err = buildRecovery(v.ID(), u.Secret, shareSet, threshold, contacts)
			if err != nil {
				return nil, nil, err
			}
		}
		c.Contacts = dir
		return func(nv *Vault) { nv.Recovery = rec }, ReconfiguredPayload(rec.Threshold, rec.Total, shareSet), nil
	})
	return err
}

// RemoveRecovery removes the recovery circle and records the owner's repeat
// acknowledgement for the resulting no-recovery configuration.
func (u *Unlocked) RemoveRecovery(owner *crypto.OwnerKeys, now, textVersion int64) error {
	if u.Vault.Recovery.Total == 0 {
		return errors.New("vault: recovery contacts are not configured")
	}
	if err := u.Reconfigure(owner, now, 0, nil); err != nil {
		return err
	}
	var err error
	u.Vault.Audit, err = Append(u.Vault.Audit, u.Vault.ID(), EventRiskAcknowledged, now,
		u.Vault.ContentSHA256(), RiskAcknowledgedPayload(uint32(textVersion), false), owner.Sig)
	if err != nil {
		return err
	}
	if _, err := u.Vault.Verify(u.Secret); err != nil {
		return err
	}
	return nil
}

// AddContact adds one contact as the next slot and re-splits. A threshold of 0
// keeps the current one.
func (u *Unlocked) AddContact(owner *crypto.OwnerKeys, now int64, c ContactInput, threshold int) error {
	if threshold == 0 {
		threshold = int(u.Vault.Recovery.Threshold)
	}
	return u.Reconfigure(owner, now, threshold, append(u.ContactInputs(), c))
}

// Rotate replaces S, reseals all content under it and reissues shares to the
// remaining contacts under a new share set. removed names are revoked: they
// are absent from the reissued share set and from the encrypted directory.
// The owner keys do not need to rotate; the owner wrap is replaced.
func (u *Unlocked) Rotate(owner *crypto.OwnerKeys, now int64, threshold int, removedNames []string) error {
	v := u.Vault
	if string(owner.Sig.PublicKey().Bytes()) != string(v.Owner.SigPublic) ||
		string(owner.KEM.PublicKey().Bytes()) != string(v.Owner.KEMPublic) {
		return ErrWrongOwner
	}
	if now < 0 {
		return errors.New("vault: negative time")
	}
	if v.Recovery.ShareSet == math.MaxUint32 {
		return errors.New("vault: share set counter exhausted")
	}
	if threshold == 0 {
		threshold = int(v.Recovery.Threshold)
	}

	removed := make(map[string]bool, len(removedNames))
	for _, name := range removedNames {
		if name == "" {
			return fmt.Errorf("%w: removed contact name is empty", ErrInvalidItem)
		}
		removed[name] = true
	}
	remaining := make([]ContactInput, 0, len(u.Contents.Contacts))
	for _, c := range u.Contents.Contacts {
		if !removed[c.Label] {
			remaining = append(remaining, ContactInput{Label: c.Label, KEMPublic: c.KEMPublic})
		}
		delete(removed, c.Label)
	}
	if len(removed) != 0 {
		for name := range removed {
			return fmt.Errorf("%w: no contact named %q", ErrInvalidItem, name)
		}
	}

	shareSet := v.Recovery.ShareSet + 1
	newSecret, err := crypto.NewSecret()
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			clear(newSecret)
		}
	}()

	rec := Recovery{ShareSet: shareSet, Shares: []Share{}}
	var dir []Contact
	if threshold != 0 || len(remaining) != 0 || v.Recovery.Total != 0 {
		rec, dir, err = buildRecovery(v.ID(), newSecret, shareSet, threshold, remaining)
		if err != nil {
			return err
		}
	}
	nextContents := u.Contents.clone()
	nextContents.Contacts = dir
	plain, err := nextContents.marshal()
	if err != nil {
		return err
	}
	defer clear(plain)
	nonce, ciphertext, err := crypto.SealContent(newSecret, v.ID(), plain)
	if err != nil {
		return err
	}
	ownerWrap, err := crypto.WrapOwner(owner.KEM.PublicKey(), v.ID(), newSecret)
	if err != nil {
		return err
	}

	nv := *v
	nv.Owner.Wrap = ownerWrap
	nv.Recovery = rec
	nv.Content = Content{Nonce: nonce, Ciphertext: ciphertext}
	nv.PrivateRecords = make([]PrivateRecord, len(v.PrivateRecords))
	copy(nv.PrivateRecords, v.PrivateRecords)
	nv.Compartments = slices.Clone(v.Compartments)
	for i := range nv.Compartments {
		file, err := nv.Compartments[i].clone()
		if err != nil {
			return err
		}
		h := file.Header
		_, compartmentID := h.IDs()
		dek, err := crypto.UnwrapHeaderOwner(u.Secret, v.ID(), compartmentID, h.PolicyGeneration, h.OwnerWrap.Nonce, h.OwnerWrap.Ciphertext)
		if err != nil {
			return err
		}
		nonce, ct, err := crypto.WrapHeaderOwner(newSecret, v.ID(), compartmentID, h.PolicyGeneration, dek)
		clear(dek)
		if err != nil {
			return err
		}
		h.OwnerWrap = PrivateOwnerWrap{Nonce: nonce, Ciphertext: ct}
		nv.Compartments[i] = *file
	}
	for i := range nv.PrivateRecords {
		r := &nv.PrivateRecords[i]
		compartmentID, err := compartmentIDBytes(r.CompartmentID)
		if err != nil {
			return err
		}
		dek, err := crypto.UnwrapCompartmentOwner(u.Secret, v.ID(), compartmentID,
			r.PolicyGeneration, r.RecordGeneration, r.OwnerWrap.Nonce, r.OwnerWrap.Ciphertext)
		if err != nil {
			return err
		}
		ownerNonce, ownerCiphertext, err := crypto.WrapCompartmentOwner(newSecret, v.ID(), compartmentID,
			r.PolicyGeneration, r.RecordGeneration, dek)
		clear(dek)
		if err != nil {
			return err
		}
		r.OwnerWrap = PrivateOwnerWrap{Nonce: ownerNonce, Ciphertext: ownerCiphertext}
		if err := r.validate(); err != nil {
			return err
		}
	}
	nv.Audit, err = Append(v.Audit, v.ID(), EventRecoveryReconfigured, now,
		nv.ContentSHA256(), ReconfiguredPayload(rec.Threshold, rec.Total, shareSet), owner.Sig)
	if err != nil {
		return err
	}
	if _, err := nv.Verify(newSecret); err != nil {
		return fmt.Errorf("vault: refusing to commit a rotation that does not verify: %w", err)
	}

	clear(u.Secret)
	u.Secret = newSecret
	u.Contents = nextContents
	u.Vault = &nv
	committed = true
	return nil
}
