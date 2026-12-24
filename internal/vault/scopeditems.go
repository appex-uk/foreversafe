package vault

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

// A collaborator's session over one v3 compartment (docs/format.md 15.4 and
// docs/item-objects.md section 5): it verifies the header against a pinned
// owner and a saved head, recovers the DEK from its slot and the ladder,
// verifies each item against saved item heads, and writes items by rebasing a
// stale write onto the current version.

// Failures from scoped item sessions.
var (
	ErrUnpinnedOwner   = errors.New("vault: no pinned owner key; an owner key from the fetched object is not a pin")
	ErrNotRecipient    = errors.New("vault: this key is not a recipient of the compartment")
	ErrRevoked         = errors.New("vault: this key has been revoked from the compartment")
	ErrHeaderRollback  = errors.New("vault: the served compartment header is older than the saved head")
	ErrHeaderFork      = errors.New("vault: the served compartment header is a different history from the saved head")
	ErrContended       = errors.New("vault: the item kept changing; the operations stay queued")
	ErrItemUnavailable = errors.New("vault: the item is not served")
	// ErrVersionUnavailable means a requested earlier version has been pruned or withheld.
	ErrVersionUnavailable = errors.New("vault: an earlier version is not available")
)

// ConflictError is the service's answer to a stale write (409 version_conflict).
type ConflictError struct{ CurrentVersion uint64 }

func (e *ConflictError) Error() string {
	return fmt.Sprintf("vault: item is at version %d", e.CurrentVersion)
}

// StalePolicyError is the service's answer to a write at the wrong generation (409 stale_policy).
type StalePolicyError struct{ CurrentGeneration uint32 }

func (e *StalePolicyError) Error() string {
	return fmt.Sprintf("vault: compartment is at generation %d", e.CurrentGeneration)
}

// ScopedStore is the service as a scoped session sees it. A hosted client
// implements it over the API (TASK-054); tests implement it in memory.
type ScopedStore interface {
	// GetHeader returns the current compartment header.
	GetHeader() (*recordchain.Header, error)
	// GetItem returns the latest event of an item, or ErrItemUnavailable.
	GetItem(key ItemKey) (*recordchain.ItemEvent, error)
	// GetVersions returns the events with after < seq <= upTo, ascending, or
	// ErrVersionUnavailable if any of them has been pruned.
	GetVersions(key ItemKey, after, upTo uint64) ([]*recordchain.ItemEvent, error)
	// PutItem writes the next event. It returns *ConflictError or *StalePolicyError
	// when the write is stale, and another error if the service refuses it.
	PutItem(e *recordchain.ItemEvent) error
}

// ItemStatus is how far an item's state has been verified.
type ItemStatus int

const (
	// StatusVerified means the item extends or equals a saved head and verified.
	StatusVerified ItemStatus = iota
	// StatusFirstUse means there is no saved head: the history verifies but freshness is unproven.
	StatusFirstUse
	// StatusUnverifiedJump means the item is ahead of the saved head and intermediate
	// versions are unavailable, so ancestry is unproven.
	StatusUnverifiedJump
	// StatusUnverifiedRekey means an owner rekey's predecessor is unavailable, so the
	// plaintext could not be compared.
	StatusUnverifiedRekey
)

func (s ItemStatus) String() string {
	return [...]string{"verified", "first use", "unverified jump", "unverified rekey"}[s]
}

// Notice reports that another writer changed an item this device has seen.
type Notice struct {
	Seq uint64
	// Kind is "changed" or "restored".
	Kind string
	// Signer is the key name ("owner" or a recipient name; the fingerprint in hex if unknown).
	Signer string
	// Fields are the plaintext fields that differ from the previous version, when readable.
	Fields []string
	// Blind is the author's claim that they wrote without seeing the version before theirs.
	Blind bool
}

// ItemView is a verified item.
type ItemView struct {
	Key     ItemKey
	Plain   *ItemPlain // nil if deleted
	Deleted bool
	Event   *recordchain.ItemEvent
	Status  ItemStatus
	Notices []Notice
}

// ScopedState is what a device must persist between sessions.
type ScopedState struct {
	HeaderHead *recordchain.HeaderHead
	Heads      map[ItemKey]recordchain.ItemHead
	// OwnOps are the operation ids this device originated, to tell its own writes from
	// another device's, including one that shares the same key.
	OwnOps [][]byte
}

// OpenScopedParams are the inputs to open a session. Owners and OwnerEpoch are
// the independently confirmed owner key history and epoch; they must not come
// from the header.
type OpenScopedParams struct {
	VaultID    crypto.VaultID
	Keys       *crypto.CompartmentKeys
	Header     *recordchain.Header
	Owners     []recordchain.OwnerKey
	OwnerEpoch uint32
	State      ScopedState
}

// ScopedItemSession is a collaborator's verified view of one compartment.
type ScopedItemSession struct {
	vault          crypto.VaultID
	comp           crypto.CompartmentID
	keys           *crypto.CompartmentKeys
	owners         []recordchain.OwnerKey
	epoch          uint32
	header         *recordchain.Header
	auth           *recordchain.ItemAuthority
	content        *recordchain.HeaderContent
	deks           map[uint32][]byte
	headerHead     *recordchain.HeaderHead
	heads          map[ItemKey]recordchain.ItemHead
	pending        map[ItemKey]*ItemView
	bases          map[ItemKey]*ItemPlain
	ownOps         map[string]bool
	signer         EventSigner
	names          map[string]string
	firstUseHeader bool
	events         map[ItemKey]*recordchain.ItemEvent
}

// OpenScopedItems opens a session. It refuses an unpinned owner, a header that
// does not verify against the pin, a header older than the saved head (a
// replayed pre-revocation header, PI-39) or a different history, and a key that
// is not an active recipient.
func OpenScopedItems(p OpenScopedParams) (*ScopedItemSession, error) {
	if len(p.Owners) == 0 {
		return nil, ErrUnpinnedOwner
	}
	if p.Keys == nil || p.Header == nil {
		return nil, ErrFormat
	}
	s := &ScopedItemSession{
		vault: p.VaultID, keys: p.Keys, owners: slices.Clone(p.Owners), epoch: p.OwnerEpoch,
		headerHead: p.State.HeaderHead, heads: map[ItemKey]recordchain.ItemHead{}, pending: map[ItemKey]*ItemView{},
		bases: map[ItemKey]*ItemPlain{}, ownOps: map[string]bool{}, events: map[ItemKey]*recordchain.ItemEvent{},
	}
	for k, h := range p.State.Heads {
		s.heads[k] = h
	}
	for _, id := range p.State.OwnOps {
		s.ownOps[string(id)] = true
	}
	if err := s.adoptHeader(p.Header); err != nil {
		return nil, err
	}
	return s, nil
}

// adoptHeader verifies a header and installs it, keeping the old state if
// anything fails.
func (s *ScopedItemSession) adoptHeader(h *recordchain.Header) error {
	v, comp := h.IDs()
	if v != s.vault || (s.header != nil && comp != s.comp) {
		return fmt.Errorf("%w: header is for another vault or compartment", ErrFormat)
	}
	auth, err := h.Authority(s.owners, s.epoch)
	if err != nil {
		return err
	}
	verdict := h.CompareHead(s.headerHead)
	switch verdict {
	case recordchain.VerdictRollback:
		return ErrHeaderRollback
	case recordchain.VerdictFork:
		return ErrHeaderFork
	}
	fp := crypto.CompartmentFingerprint(s.vault, comp, s.keys.KEM.PublicKey().Bytes(), s.keys.Sig.PublicKey().Bytes())
	var slot *recordchain.CompartmentSlot
	for i := range h.Slots {
		if bytes.Equal(h.Slots[i].Fingerprint, fp[:]) {
			slot = &h.Slots[i]
		}
	}
	if slot == nil {
		for _, r := range h.RetiredSlots {
			if bytes.Equal(r.Fingerprint, fp[:]) {
				return ErrRevoked
			}
		}
		return ErrNotRecipient
	}
	dek, err := crypto.UnwrapCompartmentDEK(s.keys.KEM, crypto.CompartmentSlotContext{
		VaultID: s.vault, CompartmentID: comp, Generation: h.PolicyGeneration, Index: slot.Index, Fingerprint: fp,
	}, slot.Wrapped)
	if err != nil {
		return err
	}
	deks, err := crypto.LadderDEKs(dek, h.PolicyGeneration, h.Ladder, s.vault, comp)
	if err != nil {
		return err
	}
	plain, err := crypto.OpenHeaderContent(dek, s.vault, comp, h.PolicyGeneration, h.Content.Nonce, h.Content.Ciphertext)
	if err != nil {
		return err
	}
	content, err := recordchain.ParseHeaderContent(plain)
	if err != nil {
		return err
	}
	if err := h.CheckCutovers(auth, content.Cutovers); err != nil {
		return err
	}
	names := map[string]string{}
	var policy PrivatePolicy
	if err := strictjson.Unmarshal(content.Policy, &policy); err != nil {
		return fmt.Errorf("%w: policy statement: %v", ErrFormat, err)
	}
	if err := validateItemPolicyStatement(s.vault, h, &policy, s.owners); err != nil {
		return err
	}
	for _, k := range policy.Keys {
		names[string(k.Fingerprint)] = k.Name
	}
	for _, o := range s.owners {
		ofp := privateOwnerFingerprint(o.SigPublic)
		names[string(ofp[:])] = "owner"
	}
	head := h.Head()
	s.comp, s.header, s.auth, s.content, s.deks, s.names = comp, h, auth, content, deks, names
	s.headerHead = &head
	s.signer = RecipientSigner(s.vault, comp, s.keys, s.epoch)
	s.firstUseHeader = verdict == recordchain.VerdictNew
	return nil
}

// RefreshHeader installs a newer header (for example after stale_policy). The
// old state is kept if it fails; ErrRevoked means this key was removed.
func (s *ScopedItemSession) RefreshHeader(h *recordchain.Header) error { return s.adoptHeader(h) }

// Generation returns the header's policy generation.
func (s *ScopedItemSession) Generation() uint32 { return s.header.PolicyGeneration }

// Name returns the compartment name.
func (s *ScopedItemSession) Name() string { return s.content.Name }

// State returns what must be persisted. Accepted heads only: an item awaiting
// acknowledgement is not included.
func (s *ScopedItemSession) State() ScopedState {
	st := ScopedState{HeaderHead: s.headerHead, Heads: map[ItemKey]recordchain.ItemHead{}}
	for k, h := range s.heads {
		st.Heads[k] = h
	}
	for id := range s.ownOps {
		st.OwnOps = append(st.OwnOps, []byte(id))
	}
	slices.SortFunc(st.OwnOps, bytes.Compare)
	return st
}

// KeyName resolves a signer fingerprint to the name in the header's policy.
func (s *ScopedItemSession) KeyName(fp []byte) string {
	if n, ok := s.names[string(fp)]; ok {
		return n
	}
	return fmt.Sprintf("%x", fp)
}

func (s *ScopedItemSession) own(e *recordchain.ItemEvent) bool {
	for _, id := range e.OpIDs {
		if s.ownOps[string(id)] {
			return true
		}
	}
	return false
}

// Acknowledge accepts an item whose freshness or ancestry is unproven (first
// use, or an unverified jump) and saves its head, so later rollbacks below it
// are detected (docs/sync.md 9.3).
func (s *ScopedItemSession) Acknowledge(key ItemKey) bool {
	v, ok := s.pending[key]
	if ok {
		s.commit(v)
	}
	return ok
}

// ReadItem fetches an item and verifies it against the header, the saved head
// and the cutover lists, decrypts it, and reports what changed since this
// device last saw it.
func (s *ScopedItemSession) ReadItem(store ScopedStore, key ItemKey) (*ItemView, error) {
	view, _, err := s.fetchFresh(store, key)
	if err != nil {
		return nil, err
	}
	if view.Status == StatusVerified {
		s.commit(view)
	} else {
		s.pending[key] = view
	}
	return view, nil
}

func (s *ScopedItemSession) commit(v *ItemView) {
	s.heads[v.Key] = v.Event.Head()
	delete(s.pending, v.Key)
	s.bases[v.Key] = v.Plain
	s.events[v.Key] = v.Event
}

// fetchFresh is fetch that, when the item is at a newer generation than the session's header,
// fetches and verifies the header once and tries again.
func (s *ScopedItemSession) fetchFresh(store ScopedStore, key ItemKey) (*ItemView, []*recordchain.ItemEvent, error) {
	view, run, err := s.fetch(store, key)
	if !errors.Is(err, recordchain.ErrStalePolicy) {
		return view, run, err
	}
	h, herr := store.GetHeader()
	if herr != nil {
		return nil, nil, herr
	}
	if rerr := s.RefreshHeader(h); rerr != nil {
		return nil, nil, rerr
	}
	return s.fetch(store, key)
}

// fetch performs the verification of docs/format.md 15.4 for one item without saving anything.
// It returns the verified run of events it proved, ascending, ending at the latest.
func (s *ScopedItemSession) fetch(store ScopedStore, key ItemKey) (*ItemView, []*recordchain.ItemEvent, error) {
	latest, err := store.GetItem(key)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(latest.ItemID, key[:]) {
		return nil, nil, fmt.Errorf("%w: the served event is for another item", recordchain.ErrInvalidItem)
	}
	var saved *recordchain.ItemHead
	if h, ok := s.heads[key]; ok {
		saved = &h
	}
	status := StatusVerified
	var run []*recordchain.ItemEvent
	switch recordchain.CompareHead(saved, latest) {
	case recordchain.VerdictRollback:
		return nil, nil, recordchain.ErrItemRollback
	case recordchain.VerdictFork:
		return nil, nil, recordchain.ErrItemFork
	case recordchain.VerdictSame:
		if _, err := recordchain.VerifyItemHead(s.auth, s.content.Cutovers, latest); err != nil {
			return nil, nil, err
		}
		run = []*recordchain.ItemEvent{latest}
	case recordchain.VerdictExtends:
		run = []*recordchain.ItemEvent{latest}
		if _, err := recordchain.VerifyItemRun(s.auth, s.content.Cutovers, saved, run); err != nil {
			return nil, nil, err
		}
	case recordchain.VerdictJump, recordchain.VerdictNew:
		var after uint64
		if saved != nil {
			after = saved.Seq
		}
		var mid []*recordchain.ItemEvent
		var gerr error
		if latest.Seq-1 > after {
			mid, gerr = store.GetVersions(key, after, latest.Seq-1)
		}
		switch {
		case gerr == nil:
			run = append(mid, latest)
			if _, err := recordchain.VerifyItemRun(s.auth, s.content.Cutovers, saved, run); err != nil {
				return nil, nil, err
			}
			if saved == nil {
				status = StatusFirstUse
			}
		case errors.Is(gerr, ErrVersionUnavailable):
			if _, err := recordchain.VerifyItemHead(s.auth, s.content.Cutovers, latest); err != nil {
				return nil, nil, err
			}
			run = []*recordchain.ItemEvent{latest}
			status = StatusUnverifiedJump
		default:
			return nil, nil, gerr
		}
	}
	plains := make([]*ItemPlain, len(run))
	for i, e := range run {
		if e.Live() {
			if plains[i], err = openEventPlain(s.deks, s.vault, e); err != nil {
				return nil, nil, err
			}
		}
	}
	view := &ItemView{Key: key, Event: latest, Status: status, Deleted: !latest.Live(), Plain: plains[len(plains)-1]}
	if err := s.checkRekeys(view, saved, run, plains); err != nil {
		return nil, nil, err
	}
	s.notices(view, saved, run, plains)
	return view, run, nil
}

// checkRekeys verifies that each owner rekey in the run preserved the plaintext. The first
// event of a run follows the saved head, whose plaintext this device holds only if it has
// read the item in this session; if it cannot compare, the item is marked unverified rather
// than silently trusted (docs/format.md 15.4 step 6).
func (s *ScopedItemSession) checkRekeys(view *ItemView, saved *recordchain.ItemHead, run []*recordchain.ItemEvent, plains []*ItemPlain) error {
	for i, e := range run {
		if e.Kind != recordchain.KindRekey {
			continue
		}
		switch {
		case i > 0:
			if err := CheckRekey(s.deks, s.vault, run[i-1], e); err != nil {
				return err
			}
		case saved != nil && s.events[view.Key] != nil && s.events[view.Key].Head() == *saved:
			before := s.bases[view.Key]
			if (before == nil) != (plains[0] == nil) || (before != nil && !samePlain(before, plains[0])) {
				return ErrRekeyChanged
			}
		default:
			view.Status = max(view.Status, StatusUnverifiedRekey)
		}
	}
	return nil
}

func samePlain(a, b *ItemPlain) bool {
	x, _ := a.Marshal()
	y, _ := b.Marshal()
	return bytes.Equal(x, y)
}

// notices reports changes by other writers: events after the saved head that did not originate
// from this device's own operation ids (so another device sharing the same key is flagged
// too), and a tombstone this device wrote that someone restored. An owner rekey that
// preserved the plaintext is a resealing, not a change.
func (s *ScopedItemSession) notices(view *ItemView, saved *recordchain.ItemHead, run []*recordchain.ItemEvent, plains []*ItemPlain) {
	var prev *recordchain.ItemEvent
	var prevPlain *ItemPlain
	if saved != nil && s.events[view.Key] != nil && s.events[view.Key].Head() == *saved {
		prev, prevPlain = s.events[view.Key], s.bases[view.Key]
	}
	for i, e := range run {
		fresh := saved == nil || e.Seq > saved.Seq
		silent := e.Kind == recordchain.KindRekey && (!e.HasBody() || (prevPlain != nil && plains[i] != nil && samePlain(prevPlain, plains[i])))
		if fresh && !s.own(e) && !silent {
			n := Notice{Seq: e.Seq, Kind: "changed", Signer: s.KeyName(e.SignerFingerprint), Blind: e.BaseSeq+1 < e.Seq}
			switch {
			case prev != nil && !prev.Live() && e.Live() && s.own(prev):
				n.Kind = "restored"
			case plains[i] != nil && prevPlain != nil:
				n.Fields = diffFields(prevPlain, plains[i])
			}
			view.Notices = append(view.Notices, n)
		}
		prev, prevPlain = e, plains[i]
	}
}

func diffFields(a, b *ItemPlain) []string {
	var out []string
	if a.Name != b.Name {
		out = append(out, "name")
	}
	if a.Kind != b.Kind {
		out = append(out, "kind")
	}
	if a.MIME != b.MIME {
		out = append(out, "mime")
	}
	if a.Value != b.Value {
		out = append(out, "value")
	}
	return out
}

// MaxRebaseTries bounds the rebase loop (docs/item-objects.md section 5).
const MaxRebaseTries = 5

// WriteResult is the outcome of a write.
type WriteResult struct {
	Key   ItemKey
	Event *recordchain.ItemEvent
	Tries int
	// Replaced is set when the write replaced another writer's newer value of a field
	// this write also changed, so the writer can be told and offered the earlier value.
	Replaced *Notice
}

// WriteItem applies field operations to an item as the next version. A stale
// write (409) is rebased: the session fetches and verifies the current event,
// replays the operations on its plaintext and writes the next version, with the
// original base_seq and the same operation id, up to MaxRebaseTries times. A
// stale_policy answer refetches and verifies the header; if this key has been
// revoked the write fails with ErrRevoked and the caller keeps the operations
// orphaned. A nil key must start with an "add" and creates a new item.
func (s *ScopedItemSession) WriteItem(store ScopedStore, now int64, key *ItemKey, ops []FieldOp) (*WriteResult, error) {
	opID, err := NewOpID()
	if err != nil {
		return nil, err
	}
	var k ItemKey
	var baseSeq uint64
	var baseKnown bool
	base := (*ItemPlain)(nil)
	if key == nil {
		if k, err = NewItemKey(); err != nil {
			return nil, err
		}
	} else {
		k = *key
		if h, ok := s.heads[k]; ok {
			baseSeq, baseKnown = h.Seq, true
		}
		base = s.bases[k]
	}
	var lastReplaced *Notice
	refreshes := 0
	for try := 1; try <= MaxRebaseTries; try++ {
		var cur *recordchain.ItemEvent
		var current *ItemPlain
		if key != nil {
			view, run, err := s.fetchFresh(store, k)
			if err != nil {
				return nil, err
			}
			cur = view.Event
			current = view.Plain
			if view.Status != StatusVerified {
				return nil, fmt.Errorf("vault: the item is %s; acknowledge it before writing", view.Status)
			}
			if !baseKnown {
				baseSeq = cur.Seq
				base = current
			}
			if view.Deleted && base == nil {
				base = s.lastLive(run)
			}
			if try > 1 && len(view.Notices) > 0 {
				n := view.Notices[len(view.Notices)-1]
				lastReplaced = &n
			}
		}
		result, overwrote, err := ReplayOps(current, base, ops, now)
		if err != nil {
			return nil, err
		}
		w := ItemWrite{
			VaultID: s.vault, CompartmentID: s.comp, Item: k, Seq: 1, Kind: recordchain.KindPut, Plain: result,
			Generation: s.auth.Generation, DEK: s.deks[s.auth.Generation], OpIDs: [][]byte{opID}, Time: now, Signer: s.signer,
		}
		if cur != nil {
			w.Seq, w.Prev, w.BaseSeq = cur.Seq+1, cur, min(baseSeq, cur.Seq)
		}
		if result == nil {
			w.Kind = recordchain.KindTombstone
		}
		e, err := BuildItemEvent(w)
		if err != nil {
			return nil, err
		}
		err = store.PutItem(e)
		var conflict *ConflictError
		var stale *StalePolicyError
		switch {
		case err == nil:
			s.ownOps[string(opID)] = true
			s.heads[k] = e.Head()
			delete(s.pending, k)
			s.bases[k] = result
			s.events[k] = e
			res := &WriteResult{Key: k, Event: e, Tries: try}
			if len(overwrote) > 0 && lastReplaced != nil {
				r := *lastReplaced
				r.Fields = overwrote
				res.Replaced = &r
			}
			return res, nil
		case errors.As(err, &conflict):
			continue
		case errors.As(err, &stale):
			h, herr := store.GetHeader()
			if herr != nil {
				return nil, herr
			}
			if err := s.RefreshHeader(h); err != nil {
				return nil, err
			}
			if refreshes++; refreshes > 3 {
				return nil, ErrContended
			}
			try-- // a header refresh is not a lost race
			continue
		default:
			return nil, err
		}
	}
	return nil, ErrContended
}

// lastLive returns the plaintext of the latest live event in a run, to restore a deleted item.
func (s *ScopedItemSession) lastLive(run []*recordchain.ItemEvent) *ItemPlain {
	for i := len(run) - 1; i >= 0; i-- {
		if run[i].Live() {
			if p, err := openEventPlain(s.deks, s.vault, run[i]); err == nil {
				return p
			}
		}
	}
	return nil
}

// HeaderIsFirstUse reports that there was no saved header head when the header was adopted, so
// the header's freshness is unproven (docs/sync.md 9.3) until the device saves its head.
func (s *ScopedItemSession) HeaderIsFirstUse() bool { return s.firstUseHeader }
