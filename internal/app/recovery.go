package app

import (
	"fmt"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/vault"
)

func short(b []byte) string { return fmt.Sprintf("%x", b[:8]) }

// RecoveryRequest is what a recoverer sends to contacts.
type RecoveryRequest struct {
	Request     []byte // send to each contact
	KeyFile     []byte // the one-time recovery key, protected; keep private
	Fingerprint string // lowercase hex of 8 bytes; read it to contacts out of band
	VaultID     string // short form
	Policy      Policy
}

// NewRecoveryRequest creates a recovery request and its one-time key.
func NewRecoveryRequest(vaultData, passphrase []byte, now int64) (*RecoveryRequest, error) {
	if err := checkPassphrase(passphrase); err != nil {
		return nil, err
	}
	v, err := vault.Parse(vaultData)
	if err != nil {
		return nil, err
	}
	if _, err := v.Verify(nil); err != nil {
		return nil, err
	}
	req, key, err := vault.NewRequest(v, now)
	if err != nil {
		return nil, err
	}
	seed, err := key.Bytes()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	keyFile, err := protect(crypto.KindContact, seed, passphrase)
	if err != nil {
		return nil, err
	}
	data, err := req.Marshal()
	if err != nil {
		return nil, err
	}
	r := v.Recovery
	return &RecoveryRequest{
		Request: data, KeyFile: keyFile, Fingerprint: fmt.Sprintf("%x", req.Fingerprint()),
		VaultID: short(v.VaultID), Policy: Policy{int(r.Threshold), int(r.Total), r.ShareSet},
	}, nil
}

// ShareDetails is what a contact must see before releasing a share.
type ShareDetails struct {
	VaultID            string // short form
	Index              int
	Policy             Policy
	RequestFingerprint string // lowercase hex of 8 bytes
}

// ShareOffer is a contact's unwrapped share awaiting a decision. Release it
// only after the contact has confirmed the details out of band. Close it when
// done.
type ShareOffer struct {
	Details ShareDetails
	held    *vault.HeldShare
	req     *vault.Request
}

// OpenShare unlocks a contact's share from the vault file and checks that the
// request is for this vault and share set. Nothing is released yet.
func OpenShare(vaultData, keyFile, passphrase, requestData []byte) (*ShareOffer, error) {
	v, err := vault.Parse(vaultData)
	if err != nil {
		return nil, err
	}
	req, err := vault.ParseRequest(requestData)
	if err != nil {
		return nil, err
	}
	key, err := loadKEMKey(keyFile, passphrase)
	if err != nil {
		return nil, err
	}
	held, err := vault.OpenContactShare(v, key)
	if err != nil {
		return nil, err
	}
	// A trial Return reports precisely why a request does not fit this vault.
	if _, err := held.Return(req); err != nil {
		held.Close()
		return nil, err
	}
	return &ShareOffer{
		Details: ShareDetails{
			VaultID: short(held.VaultID[:]), Index: int(held.Index),
			Policy:             Policy{int(held.Threshold), int(held.Total), held.ShareSet},
			RequestFingerprint: fmt.Sprintf("%x", req.Fingerprint()),
		},
		held: held, req: req,
	}, nil
}

// Release returns the share file to send to the recoverer.
func (o *ShareOffer) Release() ([]byte, error) {
	ret, err := o.held.Return(o.req)
	if err != nil {
		return nil, err
	}
	return ret.Marshal()
}

// Close zeroises the unwrapped share.
func (o *ShareOffer) Close() { o.held.Close() }

// RecoverParams are the inputs to a recovery.
type RecoverParams struct {
	Vault         []byte
	Request       []byte
	KeyFile       []byte // the one-time recovery key file
	KeyPassphrase []byte
	Shares        [][]byte // share-return files from contacts
	NewPassphrase []byte   // protects the new owner key file
	Now           int64
}

// RecoverResult is a recovered vault with new owner keys.
type RecoverResult struct {
	Vault        []byte // new vault file; the original is not modified
	OwnerKeyFile []byte
	Returned     int
	Usable       int
	Items        int
	Contacts     []ContactInfo
	Session      *Session
}

// Recover rebuilds a vault from contacts' shares, without the old owner key,
// and issues new owner keys. See vault.Recover for the subset search.
func Recover(p RecoverParams) (*RecoverResult, vault.RecoverStats, error) {
	var stats vault.RecoverStats
	if err := checkPassphrase(p.NewPassphrase); err != nil {
		return nil, stats, err
	}
	v, err := vault.Parse(p.Vault)
	if err != nil {
		return nil, stats, err
	}
	req, err := vault.ParseRequest(p.Request)
	if err != nil {
		return nil, stats, err
	}
	returns := make([]*vault.ShareReturn, len(p.Shares))
	for i, data := range p.Shares {
		if returns[i], err = vault.ParseShareReturn(data); err != nil {
			return nil, stats, fmt.Errorf("share %d: %w", i+1, err)
		}
	}
	key, err := loadKEMKey(p.KeyFile, p.KeyPassphrase)
	if err != nil {
		return nil, stats, err
	}
	u, stats, err := vault.Recover(v, req, key, returns)
	if err != nil {
		return nil, stats, err
	}
	owner, err := crypto.GenerateOwnerKeys()
	if err != nil {
		u.Close()
		return nil, stats, err
	}
	if err := u.ReplaceOwner(owner, p.Now); err != nil {
		u.Close()
		return nil, stats, err
	}
	data, err := u.Vault.Marshal()
	if err != nil {
		u.Close()
		return nil, stats, err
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
		return nil, stats, fmt.Errorf("self-check failed: %w", err)
	}
	seed, err := owner.Seed()
	if err != nil {
		u.Close()
		return nil, stats, err
	}
	defer clear(seed)
	keyFile, err := protect(crypto.KindOwner, seed, p.NewPassphrase)
	if err != nil {
		u.Close()
		return nil, stats, err
	}
	s := &Session{owner: owner, u: u}
	return &RecoverResult{
		Vault: data, OwnerKeyFile: keyFile, Returned: stats.Returned, Usable: stats.Usable,
		Items: len(u.Contents.Items), Contacts: s.Contacts(), Session: s,
	}, stats, nil
}
