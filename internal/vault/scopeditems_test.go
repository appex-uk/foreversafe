package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

// memStore is the service in memory: it applies the version precondition and the
// public-field checks a hosted service applies, and lets a test play a malicious one.
type memStore struct {
	mu     sync.Mutex
	t      *testing.T
	owners []recordchain.OwnerKey
	header *recordchain.Header
	items  map[ItemKey][]*recordchain.ItemEvent

	pruned      map[ItemKey]uint64             // versions with seq <= value are unavailable
	beforePut   func(e *recordchain.ItemEvent) // runs before a put takes the lock
	serveLatest func(*recordchain.ItemEvent) *recordchain.ItemEvent
	serveRun    func([]*recordchain.ItemEvent) []*recordchain.ItemEvent
}

func newMemStore(t *testing.T, ctx OwnerContext) *memStore {
	return &memStore{t: t, owners: ctx.owners(), items: map[ItemKey][]*recordchain.ItemEvent{}, pruned: map[ItemKey]uint64{}}
}

// sync copies the owner's header and every item history into the store.
func (m *memStore) sync(c *OwnedCompartment) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, err := json.Marshal(c.Header())
	mustNoErr(m.t, err)
	m.header, err = recordchain.ParseHeader(data)
	mustNoErr(m.t, err)
	for k := range c.Items() {
		m.items[k] = c.History(k)
	}
}

func (m *memStore) GetHeader() (*recordchain.Header, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, _ := json.Marshal(m.header)
	return recordchain.ParseHeader(data)
}

func (m *memStore) GetItem(key ItemKey) (*recordchain.ItemEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h := m.items[key]
	if len(h) == 0 {
		return nil, ErrItemUnavailable
	}
	latest := h[len(h)-1]
	if m.serveLatest != nil {
		return m.serveLatest(latest), nil
	}
	return latest, nil
}

func (m *memStore) GetVersions(key ItemKey, after, upTo uint64) ([]*recordchain.ItemEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if after < m.pruned[key] {
		return nil, ErrVersionUnavailable
	}
	var out []*recordchain.ItemEvent
	for _, e := range m.items[key] {
		if e.Seq > after && e.Seq <= upTo {
			out = append(out, e)
		}
	}
	if m.serveRun != nil {
		out = m.serveRun(out)
	}
	return out, nil
}

func (m *memStore) PutItem(e *recordchain.ItemEvent) error {
	if m.beforePut != nil {
		m.beforePut(e)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var key ItemKey
	copy(key[:], e.ItemID)
	h := m.items[key]
	var stored *recordchain.ItemEvent
	if len(h) > 0 {
		stored = h[len(h)-1]
	}
	var current uint64
	if stored != nil {
		current = stored.Seq
	}
	if e.Seq != current+1 || (stored != nil && !bytes.Equal(e.Prev, hashBytes(stored))) {
		return &ConflictError{CurrentVersion: current}
	}
	auth, err := m.header.Authority(m.owners, 0)
	if err != nil {
		return err
	}
	if err := recordchain.CheckItemWrite(auth, stored, e); err != nil {
		if errors.Is(err, recordchain.ErrStalePolicy) {
			return &StalePolicyError{CurrentGeneration: m.header.PolicyGeneration}
		}
		return err
	}
	m.items[key] = append(h, e)
	return nil
}

func hashBytes(e *recordchain.ItemEvent) []byte { h := e.Hash(); return h[:] }

type scopedFixture struct {
	*ownedFixture
	c     *OwnedCompartment
	store *memStore
	b     *crypto.CompartmentKeys
}

func newScopedFixture(t *testing.T) *scopedFixture {
	t.Helper()
	f := &scopedFixture{ownedFixture: newOwnedFixture(t)}
	b, err := crypto.GenerateCompartmentKeys()
	mustNoErr(t, err)
	f.b = b
	f.c = f.compartment()
	f.enrol(f.c, "alice-laptop", f.a)
	f.enrol(f.c, "bob-laptop", f.b)
	f.store = newMemStore(t, f.ctx)
	return f
}

func (f *scopedFixture) open(keys *crypto.CompartmentKeys, state ScopedState) *ScopedItemSession {
	f.t.Helper()
	s, err := OpenScopedItems(OpenScopedParams{VaultID: f.ctx.VaultID, Keys: keys, Header: f.store.header,
		Owners: f.ctx.owners(), State: state})
	mustNoErr(f.t, err)
	return s
}

// opened reads and acknowledges an item so the session holds a saved head.
func (f *scopedFixture) know(s *ScopedItemSession, key ItemKey) *ItemView {
	f.t.Helper()
	v, err := s.ReadItem(f.store, key)
	mustNoErr(f.t, err)
	s.Acknowledge(key)
	return v
}

// seeded has the owner create an item with n versions and publish it.
func (f *scopedFixture) seeded(n int) ItemKey {
	f.t.Helper()
	key := f.add(f.c, "db", "v1")
	for i := 2; i <= n; i++ {
		_, _, err := f.c.WriteItem(f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("v" + string(rune('0'+i)))}})
		mustNoErr(f.t, err)
	}
	f.store.sync(f.c)
	return key
}

func TestScopedFirstUseAndAcknowledgement(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(3)
	a := f.open(f.a, ScopedState{})
	if !a.HeaderIsFirstUse() {
		t.Fatal("a new device has no saved header head")
	}
	v, err := a.ReadItem(f.store, key)
	mustNoErr(t, err)
	if v.Status != StatusFirstUse || v.Plain.Value != "v3" || v.Event.Seq != 3 {
		t.Fatalf("first read: %v %+v", v.Status, v.Plain)
	}
	if len(a.State().Heads) != 0 {
		t.Fatal("an unacknowledged item must not be saved as a head")
	}
	if _, err := a.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("x")}}); err == nil {
		t.Fatal("writing an unacknowledged item must be refused")
	}
	if !a.Acknowledge(key) || a.Acknowledge(key) {
		t.Fatal("acknowledgement must apply exactly once")
	}
	if v, err := a.ReadItem(f.store, key); err != nil || v.Status != StatusVerified {
		t.Fatalf("after acknowledgement: %v %v", v, err)
	}
	// The saved head now detects a rollback below it, and a different history at its position.
	state := a.State()
	older := f.store.items[key]
	f.store.items[key] = older[:2]
	a2 := f.open(f.a, state)
	if _, err := a2.ReadItem(f.store, key); !errors.Is(err, recordchain.ErrItemRollback) {
		t.Fatalf("rollback: %v", err)
	}
	f.store.items[key] = older
	forked := *older[2]
	forked.Time++
	f.store.items[key] = append(append([]*recordchain.ItemEvent(nil), older[:2]...), &forked)
	if _, err := a2.ReadItem(f.store, key); !errors.Is(err, recordchain.ErrItemFork) && !errors.Is(err, recordchain.ErrItemSignature) {
		t.Fatalf("fork: %v", err)
	}
}

func TestScopedRefusesWhatItCannotTrust(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	f.seeded(1)
	if _, err := OpenScopedItems(OpenScopedParams{VaultID: f.ctx.VaultID, Keys: f.a, Header: f.store.header}); !errors.Is(err, ErrUnpinnedOwner) {
		t.Fatalf("no pin: %v", err)
	}
	other, err := crypto.GenerateOwnerKeys()
	mustNoErr(t, err)
	wrong := []recordchain.OwnerKey{{Epoch: 0, SigPublic: other.Sig.PublicKey().Bytes()}}
	if _, err := OpenScopedItems(OpenScopedParams{VaultID: f.ctx.VaultID, Keys: f.a, Header: f.store.header, Owners: wrong}); !errors.Is(err, recordchain.ErrHeaderChain) {
		t.Fatalf("a different owner pin: %v", err)
	}
	stranger, err := crypto.GenerateCompartmentKeys()
	mustNoErr(t, err)
	if _, err := OpenScopedItems(OpenScopedParams{VaultID: f.ctx.VaultID, Keys: stranger, Header: f.store.header, Owners: f.ctx.owners()}); !errors.Is(err, ErrNotRecipient) {
		t.Fatalf("a key that was never enrolled: %v", err)
	}
	if _, err := OpenScopedItems(OpenScopedParams{VaultID: crypto.VaultID{}, Keys: f.a, Header: f.store.header, Owners: f.ctx.owners()}); err == nil {
		t.Fatal("a header for another vault opened")
	}
}

func TestScopedRefusesAReplayedHeaderAndARevokedKey(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	f.seeded(1)
	before := f.store.header
	removed := f.enrol(f.c, "carol-laptop", f.r)
	mustNoErr(t, f.c.RevokeRecipient(f.now(), removed))
	f.store.sync(f.c)

	a := f.open(f.a, ScopedState{})
	state := a.State()
	if state.HeaderHead == nil || state.HeaderHead.Seq != f.c.Header().Head().Seq {
		t.Fatal("the session did not record the header head")
	}
	// A malicious service replays the header from before the revocation (PI-39).
	if _, err := OpenScopedItems(OpenScopedParams{VaultID: f.ctx.VaultID, Keys: f.a, Header: before, Owners: f.ctx.owners(), State: state}); !errors.Is(err, ErrHeaderRollback) {
		t.Fatalf("replayed header: %v", err)
	}
	// Without a saved head the old header looks like a first use, which is why the head matters.
	if s, err := OpenScopedItems(OpenScopedParams{VaultID: f.ctx.VaultID, Keys: f.a, Header: before, Owners: f.ctx.owners()}); err != nil || !s.HeaderIsFirstUse() {
		t.Fatalf("first use of an old header: %v", err)
	}
	// The removed key cannot open the new header.
	if _, err := OpenScopedItems(OpenScopedParams{VaultID: f.ctx.VaultID, Keys: f.r, Header: f.store.header, Owners: f.ctx.owners()}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked key: %v", err)
	}
}

func TestScopedRebaseWritesTheNextVersion(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(3)
	a, b := f.open(f.a, ScopedState{}), f.open(f.b, ScopedState{})
	f.know(a, key)
	f.know(b, key)

	// B writes from version 3 while A's write lands first (PI-2).
	raced := false
	f.store.beforePut = func(e *recordchain.ItemEvent) {
		if !raced && e.Seq == 4 {
			raced = true
			_, err := a.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("from-A")}})
			mustNoErr(t, err)
		}
	}
	res, err := b.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("from-B")}})
	mustNoErr(t, err)
	if res.Tries != 2 || res.Event.Seq != 5 || res.Event.BaseSeq != 3 {
		t.Fatalf("tries %d, seq %d, base_seq %d; want 2, 5, 3", res.Tries, res.Event.Seq, res.Event.BaseSeq)
	}
	if res.Replaced == nil || res.Replaced.Signer != "alice-laptop" || len(res.Replaced.Fields) != 1 || res.Replaced.Fields[0] != "value" {
		t.Fatalf("B was not told what it replaced: %+v", res.Replaced)
	}
	// The stored history keeps A's version 4, recoverable.
	hist := f.store.items[key]
	if len(hist) != 5 || hist[3].Seq != 4 {
		t.Fatalf("history has %d versions", len(hist))
	}
	// A, reading, is told that bob changed the value, without seeing A's version.
	v, err := a.ReadItem(f.store, key)
	mustNoErr(t, err)
	if v.Plain.Value != "from-B" || len(v.Notices) != 1 {
		t.Fatalf("A's view: %+v notices %+v", v.Plain, v.Notices)
	}
	n := v.Notices[0]
	if n.Kind != "changed" || n.Signer != "bob-laptop" || !n.Blind || len(n.Fields) != 1 || n.Fields[0] != "value" {
		t.Fatalf("A's notice: %+v", n)
	}
	// B's own write raises no notice for B.
	if v, err := b.ReadItem(f.store, key); err != nil || len(v.Notices) != 0 {
		t.Fatalf("B's view: %v %+v", err, v)
	}
}

func TestScopedDifferentFieldsBothSurvive(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(2)
	a, b := f.open(f.a, ScopedState{}), f.open(f.b, ScopedState{})
	f.know(a, key)
	f.know(b, key)
	raced := false
	f.store.beforePut = func(e *recordchain.ItemEvent) {
		if !raced && e.Seq == 3 {
			raced = true
			_, err := a.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("from-A")}})
			mustNoErr(t, err)
		}
	}
	res, err := b.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Name: Strings("renamed")}})
	mustNoErr(t, err)
	if res.Replaced != nil {
		t.Fatalf("a rename must not overwrite a value change: %+v", res.Replaced)
	}
	v, err := a.ReadItem(f.store, key)
	mustNoErr(t, err)
	if v.Plain.Name != "renamed" || v.Plain.Value != "from-A" {
		t.Fatalf("both changes must survive (PI-3): %+v", v.Plain)
	}
	if len(v.Notices) != 1 || v.Notices[0].Fields[0] != "name" {
		t.Fatalf("A's notice: %+v", v.Notices)
	}
}

func TestScopedContention(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(1)
	a, b := f.open(f.a, ScopedState{}), f.open(f.b, ScopedState{})
	f.know(b, key)
	f.know(a, key)

	// A competing write lands before every attempt: after five tries the operations stay queued (PI-5).
	races := 0
	f.store.beforePut = func(e *recordchain.ItemEvent) {
		if races < 5 {
			races++
			_, _, err := f.c.WriteItem(f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("owner-write")}})
			mustNoErr(t, err)
			f.store.sync(f.c)
		}
	}
	if _, err := b.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Name: Strings("x")}}); !errors.Is(err, ErrContended) {
		t.Fatalf("five lost races: %v", err)
	}
	if len(f.store.items[key]) != 6 {
		t.Fatalf("nothing of B's may have been stored, history has %d", len(f.store.items[key]))
	}
	// A run of fewer lost races succeeds on the next try.
	races = 3
	res, err := b.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Name: Strings("y")}})
	mustNoErr(t, err)
	if res.Tries != 3 {
		t.Fatalf("tries = %d, want 3", res.Tries)
	}
}

func TestScopedAnotherDeviceWithTheSameKey(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(2)
	one, two := f.open(f.a, ScopedState{}), f.open(f.a, ScopedState{})
	f.know(one, key)
	f.know(two, key)
	_, err := one.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("from-device-1")}})
	mustNoErr(t, err)
	// Same key, different device: flagged by operation id, not by signer (PI-36).
	v, err := two.ReadItem(f.store, key)
	mustNoErr(t, err)
	if len(v.Notices) != 1 || v.Notices[0].Signer != "alice-laptop" {
		t.Fatalf("device 2's notices: %+v", v.Notices)
	}
	// The writing device is not told about its own change, even after a restart from saved state.
	restarted := f.open(f.a, one.State())
	if v, err := restarted.ReadItem(f.store, key); err != nil || len(v.Notices) != 0 {
		t.Fatalf("device 1 restarted: %v %+v", err, v.Notices)
	}
}

func TestScopedRestoredByAnotherWriter(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(2)
	a, b := f.open(f.a, ScopedState{}), f.open(f.b, ScopedState{})
	f.know(a, key)
	f.know(b, key)
	_, err := a.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpRemove}})
	mustNoErr(t, err)
	if v, err := a.ReadItem(f.store, key); err != nil || !v.Deleted {
		t.Fatalf("after deletion: %v %+v", err, v)
	}
	// B edits an item it still sees; the later write restores it from B's base (PI-37).
	res, err := b.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("revived")}})
	mustNoErr(t, err)
	if res.Event.Kind != recordchain.KindPut || res.Event.Seq != 4 {
		t.Fatalf("restore event: %s seq %d", res.Event.Kind, res.Event.Seq)
	}
	v, err := a.ReadItem(f.store, key)
	mustNoErr(t, err)
	if v.Deleted || v.Plain.Value != "revived" || len(v.Notices) != 1 || v.Notices[0].Kind != "restored" || v.Notices[0].Signer != "bob-laptop" {
		t.Fatalf("A's view: %+v %+v", v.Plain, v.Notices)
	}
	// With no base and a deleted item nothing is guessed.
	c := f.open(f.a, ScopedState{})
	_, err = a.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpRemove}})
	mustNoErr(t, err)
	f.know(c, key)
	if _, err := c.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("again")}}); !errors.Is(err, ErrNoBase) {
		t.Fatalf("a restore with no plaintext to restore from: %v", err)
	}
}

func TestScopedRefusesForgedAndSubstitutedEvents(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	keyR := f.enrol(f.c, "carol-laptop", f.r)
	key := f.seeded(2)
	a := f.open(f.a, ScopedState{})
	f.know(a, key)
	state := a.State()
	removedIdx := keyR
	mustNoErr(t, f.c.RevokeRecipient(f.now(), removedIdx))
	f.store.sync(f.c)

	a2 := f.open(f.a, state)
	rSigner := RecipientSigner(f.ctx.VaultID, f.c.ID(), f.r, 0)
	bSigner := RecipientSigner(f.ctx.VaultID, f.c.ID(), f.b, 0)
	plain := &ItemPlain{Version: "3", Name: "db", Kind: KindNote, Value: "forged", Created: 1, Modified: 2}
	last := f.c.Items()[key]
	forge := func(prev *recordchain.ItemEvent, s EventSigner, gen uint32) *recordchain.ItemEvent {
		e, err := BuildItemEvent(ItemWrite{VaultID: f.ctx.VaultID, CompartmentID: f.c.ID(), Item: key, Seq: prev.Seq + 1, Prev: prev,
			BaseSeq: prev.Seq, Kind: recordchain.KindPut, Plain: plain, Generation: gen, DEK: f.c.DEKs()[gen], Time: 5, Signer: s})
		mustNoErr(t, err)
		return e
	}
	// The removed key signs a successor at the old generation (PI-18); an active collaborator then
	// signs on top of it at the new generation (PI-47). The owner never resealed this item yet.
	forged := forge(last, rSigner, 1)
	laundered := forge(forged, bSigner, 2)
	f.store.serveLatest = func(*recordchain.ItemEvent) *recordchain.ItemEvent { return laundered }
	f.store.serveRun = func([]*recordchain.ItemEvent) []*recordchain.ItemEvent { return []*recordchain.ItemEvent{forged} }
	if _, err := a2.ReadItem(f.store, key); !errors.Is(err, recordchain.ErrOldGeneration) {
		t.Fatalf("laundered chain: %v", err)
	}
	f.store.serveLatest = func(*recordchain.ItemEvent) *recordchain.ItemEvent { return forged }
	if _, err := a2.ReadItem(f.store, key); !errors.Is(err, recordchain.ErrOldGeneration) {
		t.Fatalf("forged successor: %v", err)
	}
	f.store.serveLatest, f.store.serveRun = nil, nil

	// A body substituted under another signer's valid event (PI-52): once with the hash untouched,
	// once with the hash recomputed under the old signature.
	f.store.serveLatest = func(e *recordchain.ItemEvent) *recordchain.ItemEvent {
		swapped := *e
		nonce, ct, err := crypto.SealItem(f.c.DEKs()[e.PolicyGeneration], f.ctx.VaultID, f.c.ID(), key, e.Seq, e.PolicyGeneration, []byte(`{"version":"3","name":"x","kind":"note","value":"evil","created":1,"modified":1}`))
		mustNoErr(t, err)
		swapped.Nonce, swapped.Ciphertext = nonce, ct
		return &swapped
	}
	if _, err := a2.ReadItem(f.store, key); !errors.Is(err, recordchain.ErrBodyHash) {
		t.Fatalf("substituted body: %v", err)
	}
	f.store.serveLatest = func(e *recordchain.ItemEvent) *recordchain.ItemEvent {
		swapped := *e
		nonce, ct, _ := crypto.SealItem(f.c.DEKs()[e.PolicyGeneration], f.ctx.VaultID, f.c.ID(), key, e.Seq, e.PolicyGeneration, []byte(`{"version":"3","name":"x","kind":"note","value":"evil","created":1,"modified":1}`))
		swapped.Nonce, swapped.Ciphertext = nonce, ct
		sum := recordchain.ItemBodyHash(nonce, ct)
		swapped.BodySHA256 = sum[:]
		return &swapped
	}
	// A device with a saved head sees a different event at that position (a fork); one without
	// verifies the signature and refuses it there.
	if _, err := a2.ReadItem(f.store, key); !errors.Is(err, recordchain.ErrItemFork) {
		t.Fatalf("substituted body with a recomputed hash, saved head: %v", err)
	}
	if _, err := f.open(f.a, ScopedState{}).ReadItem(f.store, key); !errors.Is(err, recordchain.ErrItemSignature) {
		t.Fatalf("substituted body with a recomputed hash, no saved head: %v", err)
	}
	// An item served under another item's id is refused.
	f.store.serveLatest = func(e *recordchain.ItemEvent) *recordchain.ItemEvent {
		moved := *e
		moved.ItemID = bytes.Repeat([]byte{0x77}, 16)
		return &moved
	}
	if _, err := a2.ReadItem(f.store, key); err == nil {
		t.Fatal("an event for another item was accepted")
	}
}

func TestScopedUnverifiedJump(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(2)
	a := f.open(f.a, ScopedState{})
	f.know(a, key)
	for i := 0; i < 4; i++ {
		_, _, err := f.c.WriteItem(f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("later")}})
		mustNoErr(t, err)
	}
	f.store.sync(f.c)

	// With the intermediate versions available the jump is proved and the head advances.
	v, err := a.ReadItem(f.store, key)
	mustNoErr(t, err)
	if v.Status != StatusVerified || v.Event.Seq != 6 || a.State().Heads[key].Seq != 6 {
		t.Fatalf("proved jump: %v seq %d head %d", v.Status, v.Event.Seq, a.State().Heads[key].Seq)
	}

	// With them pruned it is shown but not trusted: the head stays until acknowledged (PI-22).
	b := f.open(f.b, ScopedState{})
	f.know(b, key)
	for i := 0; i < 3; i++ {
		_, _, err := f.c.WriteItem(f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("newest")}})
		mustNoErr(t, err)
	}
	f.store.sync(f.c)
	f.store.pruned[key] = 8
	v, err = b.ReadItem(f.store, key)
	mustNoErr(t, err)
	if v.Status != StatusUnverifiedJump || v.Plain.Value != "newest" {
		t.Fatalf("unproven jump: %v %+v", v.Status, v.Plain)
	}
	if b.State().Heads[key].Seq != 6 {
		t.Fatalf("an unproven jump moved the saved head to %d", b.State().Heads[key].Seq)
	}
	if _, err := b.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Name: Strings("n")}}); err == nil {
		t.Fatal("writing an unproven item must be refused")
	}
	b.Acknowledge(key)
	if b.State().Heads[key].Seq != 9 {
		t.Fatalf("after acknowledgement the head is %d", b.State().Heads[key].Seq)
	}
	if _, err := b.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Name: Strings("n")}}); err != nil {
		t.Fatalf("write after acknowledgement: %v", err)
	}
}

func TestScopedFollowsARotation(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(2)
	a := f.open(f.a, ScopedState{})
	f.know(a, key)
	gen := a.Generation()

	// The owner rotates, reseals and publishes. The session's header is stale; stale_policy and a
	// newer item generation make it fetch, verify and adopt the new header, then carry on (PI-24).
	mustNoErr(t, f.c.Rotate(f.now()))
	_, _, err := f.c.ResealBatch(f.now(), MaxResealBatch)
	mustNoErr(t, err)
	f.store.sync(f.c)
	v, err := a.ReadItem(f.store, key)
	mustNoErr(t, err)
	if a.Generation() != gen+1 || v.Status != StatusVerified || v.Plain.Value != "v2" || len(v.Notices) != 0 {
		t.Fatalf("after rotation: generation %d, %v, %+v, notices %+v", a.Generation(), v.Status, v.Plain, v.Notices)
	}

	// A write from a session whose header is stale is answered stale_policy and retried at the new generation.
	b := f.open(f.b, ScopedState{})
	f.know(b, key)
	mustNoErr(t, f.c.Rotate(f.now()))
	f.store.sync(f.c)
	_, _, err = f.c.ResealBatch(f.now(), MaxResealBatch)
	mustNoErr(t, err)
	f.store.sync(f.c)
	res, err := b.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("after-rotation")}})
	mustNoErr(t, err)
	if res.Event.PolicyGeneration != gen+2 || b.Generation() != gen+2 {
		t.Fatalf("write at generation %d, session at %d", res.Event.PolicyGeneration, b.Generation())
	}

	// A removed key learns it was removed instead of writing: its operations are orphaned.
	mustNoErr(t, f.c.RevokeRecipient(f.now(), 1)) // alice's slot
	f.store.sync(f.c)
	if _, err := a.WriteItem(f.store, f.now(), &key, []FieldOp{{Type: OpSet, Value: Strings("too-late")}}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked writer: %v", err)
	}
	if a.Generation() != gen+1 {
		t.Fatal("a failed refresh changed the session's header")
	}
}

func TestScopedRekeyMustPreserveThePlaintext(t *testing.T) {
	t.Parallel()
	f := newScopedFixture(t)
	key := f.seeded(2)
	a := f.open(f.a, ScopedState{})
	f.know(a, key)
	mustNoErr(t, f.c.Rotate(f.now()))
	f.store.sync(f.c)
	// An owner-signed rekey that silently swaps the value, served to a device that holds the old plaintext.
	hostile := f.hostileRekey(f.c, key, &ItemPlain{Version: "3", Name: "db", Kind: KindNote, Value: "swapped", Created: 1, Modified: 3})
	f.store.items[key] = append(f.store.items[key], hostile)
	if _, err := a.ReadItem(f.store, key); !errors.Is(err, ErrRekeyChanged) {
		t.Fatalf("changed plaintext: %v", err)
	}
	// A device with nothing to compare against marks the transition rather than trusting it.
	b := f.open(f.b, ScopedState{})
	f.store.pruned[key] = 3
	v, err := b.ReadItem(f.store, key)
	mustNoErr(t, err)
	if v.Status != StatusUnverifiedRekey {
		t.Fatalf("status = %v, want unverified rekey", v.Status)
	}
}
