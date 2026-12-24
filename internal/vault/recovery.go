package vault

import (
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"encoding/json"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

// Recovery message formats (docs/format.md section 8).
const (
	RequestFormat     = "foreversafe-recovery-request"
	ShareReturnFormat = "foreversafe-share-return"
	requestIDSize     = 16
)

// Failures from the recovery flow.
var (
	ErrNotAContact      = errors.New("vault: this key does not hold a share of this vault")
	ErrRequestMismatch  = errors.New("vault: recovery request does not match this vault")
	ErrBadRecoveryFile  = errors.New("vault: invalid recovery message")
	ErrRecoveryFailed   = errors.New("vault: could not recover the vault from the returned shares")
	ErrNothingToReplace = errors.New("vault: new owner keys are the same as the current ones")
	ErrNoRecovery       = errors.New("vault: recovery contacts are not configured")
)

// Request asks a contact to return their share to a recoverer's one-time key.
type Request struct {
	Format             string       `json:"format"`
	Version            int          `json:"version"`
	VaultID            crypto.Bytes `json:"vault_id"`
	ShareSet           uint32       `json:"share_set"`
	RequestID          crypto.Bytes `json:"request_id"`
	RecovererKEMPublic crypto.Bytes `json:"recoverer_kem_public"`
	Created            int64        `json:"created"`
}

// ShareReturn carries a contact's share, encrypted to the request's key.
type ShareReturn struct {
	Format    string       `json:"format"`
	Version   int          `json:"version"`
	VaultID   crypto.Bytes `json:"vault_id"`
	ShareSet  uint32       `json:"share_set"`
	Index     uint8        `json:"index"`
	RequestID crypto.Bytes `json:"request_id"`
	Sealed    crypto.Bytes `json:"sealed"`
}

// NewRequest creates a recovery request for v with a fresh one-time ML-KEM key.
// The caller keeps the private key until recovery is done.
func NewRequest(v *Vault, now int64) (*Request, hpke.PrivateKey, error) {
	if v.Recovery.Threshold == 0 {
		return nil, nil, ErrNoRecovery
	}
	key, err := crypto.GenerateKEMKey()
	if err != nil {
		return nil, nil, err
	}
	id := make([]byte, requestIDSize)
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}
	return &Request{
		Format: RequestFormat, Version: Version,
		VaultID: slices.Clone(v.VaultID), ShareSet: v.Recovery.ShareSet,
		RequestID: id, RecovererKEMPublic: key.PublicKey().Bytes(), Created: now,
	}, key, nil
}

func (r *Request) validate() error {
	if r.Format != RequestFormat || r.Version != Version || len(r.VaultID) != crypto.VaultIDSize ||
		len(r.RequestID) != requestIDSize || r.ShareSet == 0 || r.Created < 0 {
		return fmt.Errorf("%w: request", ErrBadRecoveryFile)
	}
	if _, err := crypto.ParseKEMPublicKey(r.RecovererKEMPublic); err != nil {
		return fmt.Errorf("%w: request key: %v", ErrBadRecoveryFile, err)
	}
	return nil
}

func (r *Request) Marshal() ([]byte, error) {
	out, err := json.MarshalIndent(r, "", "  ")
	return append(out, '\n'), err
}

// ParseRequest strictly parses a recovery request.
func ParseRequest(data []byte) (*Request, error) {
	var r Request
	if err := strictjson.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadRecoveryFile, err)
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Fingerprint is the first 8 bytes of SHA-256 of the recoverer's key. Contacts
// compare it out of band before releasing a share.
func (r *Request) Fingerprint() []byte {
	h := sha256.Sum256(r.RecovererKEMPublic)
	return h[:8]
}

func (r *Request) context(index uint8) crypto.ReturnContext {
	var c crypto.ReturnContext
	copy(c.VaultID[:], r.VaultID)
	copy(c.RequestID[:], r.RequestID)
	c.ShareSet, c.Index = r.ShareSet, index
	return c
}

// HeldShare is a contact's unwrapped share. Close it when done.
type HeldShare struct {
	VaultID   crypto.VaultID
	ShareSet  uint32
	Index     uint8
	Threshold uint8
	Total     uint8
	share     []byte
}

func (h *HeldShare) Close() { clear(h.share) }

// OpenContactShare finds the contact's slot in v by the fingerprint of their
// key and unwraps their share. The vault's audit chain must verify first, so a
// contact never releases a share on the strength of a tampered file.
func OpenContactShare(v *Vault, contact hpke.PrivateKey) (*HeldShare, error) {
	if _, err := v.Verify(nil); err != nil {
		return nil, err
	}
	fp := crypto.Fingerprint(contact.PublicKey())
	for _, s := range v.Recovery.Shares {
		if string(s.Fingerprint) != string(fp[:]) {
			continue
		}
		r := v.Recovery
		share, err := crypto.UnwrapShare(contact, crypto.ShareContext{
			VaultID: v.ID(), ShareSet: r.ShareSet, Index: s.Index, Threshold: r.Threshold, Total: r.Total,
		}, s.Wrapped)
		if err != nil {
			return nil, err
		}
		return &HeldShare{VaultID: v.ID(), ShareSet: r.ShareSet, Index: s.Index,
			Threshold: r.Threshold, Total: r.Total, share: share}, nil
	}
	return nil, ErrNotAContact
}

// Return seals the share to the request's key. It refuses a request for another
// vault or a different share set than the one this share belongs to.
func (h *HeldShare) Return(req *Request) (*ShareReturn, error) {
	if string(req.VaultID) != string(h.VaultID[:]) {
		return nil, fmt.Errorf("%w: it is for a different vault", ErrRequestMismatch)
	}
	if req.ShareSet != h.ShareSet {
		return nil, fmt.Errorf("%w: it is for share set %d but this copy of the vault holds set %d",
			ErrRequestMismatch, req.ShareSet, h.ShareSet)
	}
	pub, err := crypto.ParseKEMPublicKey(req.RecovererKEMPublic)
	if err != nil {
		return nil, err
	}
	sealed, err := crypto.SealShareReturn(pub, req.context(h.Index), h.share)
	if err != nil {
		return nil, err
	}
	return &ShareReturn{Format: ShareReturnFormat, Version: Version, VaultID: slices.Clone(req.VaultID),
		ShareSet: req.ShareSet, Index: h.Index, RequestID: slices.Clone(req.RequestID), Sealed: sealed}, nil
}

func (r *ShareReturn) Marshal() ([]byte, error) {
	out, err := json.MarshalIndent(r, "", "  ")
	return append(out, '\n'), err
}

// ParseShareReturn strictly parses a returned share.
func ParseShareReturn(data []byte) (*ShareReturn, error) {
	var r ShareReturn
	if err := strictjson.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadRecoveryFile, err)
	}
	if r.Format != ShareReturnFormat || r.Version != Version || len(r.VaultID) != crypto.VaultIDSize ||
		len(r.RequestID) != requestIDSize || r.ShareSet == 0 || r.Index == 0 ||
		len(r.Sealed) != shareWrapSize {
		return nil, fmt.Errorf("%w: share return", ErrBadRecoveryFile)
	}
	return &r, nil
}

// RecoverStats says what happened to the returned shares.
type RecoverStats struct {
	Returned int // returns supplied
	Usable   int // returns that matched the request and decrypted
}

// Recover rebuilds S from returned shares and opens the vault; no owner key is
// needed. Returns that do not match the request or fail to decrypt are skipped.
// Shares carry no integrity, so when more than k usable shares are available
// every k-subset is tried until one opens the content: a contact who returns a
// wrong share cannot stop recovery as long as k good shares remain.
func Recover(v *Vault, req *Request, key hpke.PrivateKey, returns []*ShareReturn) (*Unlocked, RecoverStats, error) {
	stats := RecoverStats{Returned: len(returns)}
	if v.Recovery.Threshold == 0 {
		return nil, stats, ErrNoRecovery
	}
	if string(req.VaultID) != string(v.VaultID) || req.ShareSet != v.Recovery.ShareSet {
		return nil, stats, fmt.Errorf("%w: the request is for a different vault or share set", ErrRequestMismatch)
	}
	k := int(v.Recovery.Threshold)
	seen := map[uint8]bool{}
	var shares [][]byte
	for _, r := range returns {
		if string(r.VaultID) != string(req.VaultID) || r.ShareSet != req.ShareSet ||
			string(r.RequestID) != string(req.RequestID) || r.Index == 0 || r.Index > v.Recovery.Total || seen[r.Index] {
			continue
		}
		sh, err := crypto.OpenShareReturn(key, req.context(r.Index), r.Sealed)
		if err != nil {
			continue
		}
		seen[r.Index] = true
		shares = append(shares, sh)
	}
	stats.Usable = len(shares)
	if len(shares) < k {
		return nil, stats, fmt.Errorf("%w: %d usable shares, %d needed", crypto.ErrInsufficientShares, len(shares), k)
	}

	id := v.ID()
	var found []byte
	forEachSubset(len(shares), k, func(idx []int) bool {
		pick := make([][]byte, k)
		for i, j := range idx {
			pick[i] = shares[j]
		}
		s, err := crypto.CombineShares(pick, k)
		if err != nil {
			return false
		}
		if _, err := crypto.OpenContent(s, id, v.Content.Nonce, v.Content.Ciphertext); err != nil {
			clear(s)
			return false
		}
		found = s
		return true
	})
	for _, s := range shares {
		clear(s)
	}
	if found == nil {
		return nil, stats, fmt.Errorf("%w: %v", ErrRecoveryFailed, crypto.ErrContentAuth)
	}
	u, err := OpenWithSecret(v, found)
	if err != nil {
		clear(found)
		return nil, stats, err
	}
	return u, stats, nil
}

// forEachSubset calls fn with each k-element index subset of 0..n-1 in
// lexicographic order until fn returns true.
func forEachSubset(n, k int, fn func([]int) bool) {
	idx := make([]int, k)
	for i := range idx {
		idx[i] = i
	}
	for {
		if fn(idx) {
			return
		}
		i := k - 1
		for i >= 0 && idx[i] == n-k+i {
			i--
		}
		if i < 0 {
			return
		}
		idx[i]++
		for j := i + 1; j < k; j++ {
			idx[j] = idx[j-1] + 1
		}
	}
}

// ReplaceOwner installs new owner keys after a recovery: S is wrapped to the
// new key and an owner_replaced event, signed by the new key and proving
// knowledge of S, is appended. Contents and contacts' shares are unchanged.
func (u *Unlocked) ReplaceOwner(newOwner *crypto.OwnerKeys, now int64) error {
	v := u.Vault
	if string(newOwner.KEM.PublicKey().Bytes()) == string(v.Owner.KEMPublic) ||
		string(newOwner.Sig.PublicKey().Bytes()) == string(v.Owner.SigPublic) {
		return ErrNothingToReplace
	}
	wrap, err := crypto.WrapOwner(newOwner.KEM.PublicKey(), v.ID(), u.Secret)
	if err != nil {
		return err
	}
	nv := *v
	nv.Owner = Owner{KEMPublic: newOwner.KEM.PublicKey().Bytes(), SigPublic: newOwner.Sig.PublicKey().Bytes(), Wrap: wrap}
	nv.Audit, err = ReplaceOwner(v.Audit, v.ID(), now, nv.ContentSHA256(), u.Secret, newOwner)
	if err != nil {
		return err
	}
	if _, err := nv.Verify(u.Secret); err != nil {
		return fmt.Errorf("vault: refusing to commit an owner change that does not verify: %w", err)
	}
	u.Vault = &nv
	return nil
}
