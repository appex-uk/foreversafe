package vault

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

type ownedFixture struct {
	t     *testing.T
	ctx   OwnerContext
	a, r  *crypto.CompartmentKeys
	clock int64
}

func newOwnedFixture(t *testing.T) *ownedFixture {
	t.Helper()
	id, err := crypto.NewVaultID()
	mustNoErr(t, err)
	secret, err := crypto.NewSecret()
	mustNoErr(t, err)
	owner, err := crypto.GenerateOwnerKeys()
	mustNoErr(t, err)
	a, err := crypto.GenerateCompartmentKeys()
	mustNoErr(t, err)
	r, err := crypto.GenerateCompartmentKeys()
	mustNoErr(t, err)
	return &ownedFixture{t: t, ctx: OwnerContext{VaultID: id, Secret: secret, Owner: owner}, a: a, r: r, clock: 1796999999}
}

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *ownedFixture) now() int64 { f.clock++; return f.clock }

func (f *ownedFixture) compartment() *OwnedCompartment {
	f.t.Helper()
	c, err := CreateOwnedCompartment(f.ctx, f.now(), "Team", "shared")
	mustNoErr(f.t, err)
	return c
}

func (f *ownedFixture) enrol(c *OwnedCompartment, name string, k *crypto.CompartmentKeys) uint32 {
	f.t.Helper()
	i, err := c.EnrolRecipient(f.now(), name, k.KEM.PublicKey().Bytes(), k.Sig.PublicKey().Bytes())
	mustNoErr(f.t, err)
	return i
}

func (f *ownedFixture) add(c *OwnedCompartment, name, value string) ItemKey {
	f.t.Helper()
	k, _, err := c.WriteItem(f.now(), nil, []FieldOp{{Type: OpAdd, Name: Strings(name), Kind: Strings(KindNote), Value: Strings(value)}})
	mustNoErr(f.t, err)
	return k
}

func TestOwnedCompartmentItems(t *testing.T) {
	t.Parallel()
	f := newOwnedFixture(t)
	c := f.compartment()
	f.enrol(c, "alice-laptop", f.a)
	if c.Generation() != 1 || c.Name() != "Team" {
		t.Fatalf("generation %d name %q", c.Generation(), c.Name())
	}

	// Item names need not be unique (D-26).
	one, two, three := f.add(c, "token", "one"), f.add(c, "token", "two"), f.add(c, "note", "three")
	if one == two {
		t.Fatal("two items must have distinct ids")
	}
	for k, want := range map[ItemKey]string{one: "one", two: "two", three: "three"} {
		p, deleted, err := c.ReadItem(k)
		mustNoErr(t, err)
		if deleted || p.Value != want || p.Version != "3" {
			t.Fatalf("read %x = %+v deleted=%v", k[:2], p, deleted)
		}
	}

	_, e, err := c.WriteItem(f.now(), &one, []FieldOp{{Type: OpSet, Value: Strings("one-b")}})
	mustNoErr(t, err)
	if e.Seq != 2 || e.BaseSeq != 1 || e.Kind != recordchain.KindPut {
		t.Fatalf("update event: seq %d base %d kind %s", e.Seq, e.BaseSeq, e.Kind)
	}
	p, _, err := c.ReadItem(one)
	mustNoErr(t, err)
	if p.Value != "one-b" || p.Name != "token" || p.Created >= p.Modified {
		t.Fatalf("after update: %+v", p)
	}

	mustNoErr(t, c.RemoveItem(f.now(), two))
	if p, deleted, err := c.ReadItem(two); err != nil || !deleted || p != nil {
		t.Fatalf("tombstoned item: %v %v %v", p, deleted, err)
	}
	// A later write restores it from the last live plaintext.
	_, e, err = c.WriteItem(f.now(), &two, []FieldOp{{Type: OpSet, Value: Strings("two-b")}})
	mustNoErr(t, err)
	if e.Kind != recordchain.KindPut || e.Seq != 3 {
		t.Fatalf("restore: %s seq %d", e.Kind, e.Seq)
	}
	if p, _, err := c.ReadItem(two); err != nil || p.Value != "two-b" || p.Name != "token" {
		t.Fatalf("restored: %+v %v", p, err)
	}

	// The header's authority accepts the recipient and every event verifies.
	auth, err := c.Authority()
	mustNoErr(t, err)
	if auth.Generation != 1 || len(auth.Slots) != 1 {
		t.Fatalf("authority %+v", auth)
	}
	if _, _, err := c.WriteItem(f.now(), &ItemKey{9}, []FieldOp{{Type: OpSet, Value: Strings("x")}}); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("unknown item: %v", err)
	}
	if _, _, err := c.WriteItem(f.now(), nil, []FieldOp{{Type: OpAdd, Name: Strings(""), Kind: Strings(KindNote), Value: Strings("v")}}); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("invalid item: %v", err)
	}
}

func TestEnrolmentRules(t *testing.T) {
	t.Parallel()
	f := newOwnedFixture(t)
	c := f.compartment()
	f.enrol(c, "alice-laptop", f.a)
	before := c.Header().Head()
	pub, sig := f.r.KEM.PublicKey().Bytes(), f.r.Sig.PublicKey().Bytes()
	for _, name := range []string{"ALICE-LAPTOP", "", "owner", " padded", "bad/name"} {
		if _, err := c.EnrolRecipient(f.now(), name, pub, sig); !errors.Is(err, ErrBadKeyName) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := c.EnrolRecipient(f.now(), "bob", pub[:10], sig); err == nil {
		t.Error("a short KEM key was accepted")
	}
	if c.Header().Head() != before {
		t.Fatal("a failed operation changed the header")
	}
	if idx := f.enrol(c, "bob", f.r); idx != 2 {
		t.Fatalf("second slot index = %d", idx)
	}
	mustNoErr(t, c.RenameCompartment(f.now(), "Renamed"))
	if c.Name() != "Renamed" {
		t.Fatal("rename did not apply")
	}
	if err := c.RevokeRecipient(f.now(), 9); err == nil {
		t.Fatal("revoking an unknown slot succeeded")
	}
	if c.Generation() != 1 {
		t.Fatal("a failed revocation changed the generation")
	}
}

func TestFieldOpsReplay(t *testing.T) {
	t.Parallel()
	base := &ItemPlain{Version: "3", Name: "db", Kind: KindNote, Value: "v0", Created: 1, Modified: 1}
	// A changed the value; B, working from the base, renames. Both changes survive (PI-3).
	current := &ItemPlain{Version: "3", Name: "db", Kind: KindNote, Value: "v-from-A", Created: 1, Modified: 5}
	got, overwrote, err := ReplayOps(current, base, []FieldOp{{Type: OpSet, Name: Strings("database")}}, 9)
	mustNoErr(t, err)
	if got.Name != "database" || got.Value != "v-from-A" || got.Modified != 9 || len(overwrote) != 0 {
		t.Fatalf("different fields: %+v overwrote=%v", got, overwrote)
	}
	// Both change the value: the later write wins and is flagged.
	got, overwrote, err = ReplayOps(current, base, []FieldOp{{Type: OpSet, Value: Strings("v-from-B")}}, 9)
	mustNoErr(t, err)
	if got.Value != "v-from-B" || len(overwrote) != 1 || overwrote[0] != "value" {
		t.Fatalf("same field: %+v overwrote=%v", got, overwrote)
	}
	// A set on a deleted item restores from the writer's base, and without one cannot.
	got, _, err = ReplayOps(nil, base, []FieldOp{{Type: OpSet, Value: Strings("v1")}}, 9)
	mustNoErr(t, err)
	if got.Name != "db" || got.Value != "v1" {
		t.Fatalf("restore: %+v", got)
	}
	if _, _, err := ReplayOps(nil, nil, []FieldOp{{Type: OpSet, Value: Strings("v1")}}, 9); !errors.Is(err, ErrNoBase) {
		t.Fatalf("no base: %v", err)
	}
	// A removal ends in nothing; later operations in the same batch start again from the base.
	if got, _, err := ReplayOps(current, base, []FieldOp{{Type: OpRemove}}, 9); err != nil || got != nil {
		t.Fatalf("remove: %v %v", got, err)
	}
	// An add on an existing item, an unknown operation and an invalid result are refused.
	if _, _, err := ReplayOps(current, base, []FieldOp{{Type: OpAdd, Name: Strings("x"), Kind: Strings(KindNote)}}, 9); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("add on existing: %v", err)
	}
	if _, _, err := ReplayOps(current, base, []FieldOp{{Type: "merge"}}, 9); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("unknown op: %v", err)
	}
	if _, _, err := ReplayOps(current, base, []FieldOp{{Type: OpSet, Kind: Strings("secret")}}, 9); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("invalid kind: %v", err)
	}
	// The inputs are not modified.
	if current.Value != "v-from-A" || current.Name != "db" {
		t.Fatal("ReplayOps modified its input")
	}
}

func TestRotationInBatches(t *testing.T) {
	t.Parallel()
	f := newOwnedFixture(t)
	c := f.compartment()
	f.enrol(c, "alice-laptop", f.a)
	removedIndex := f.enrol(c, "bob-laptop", f.r)

	const total, deleted = 150, 10
	keys := make([]ItemKey, total)
	for i := range keys {
		keys[i] = f.add(c, fmt.Sprintf("item-%d", i), fmt.Sprintf("value-%d", i))
	}
	for i := 0; i < deleted; i++ {
		mustNoErr(t, c.RemoveItem(f.now(), keys[i]))
	}
	oldEvents := c.Items()

	mustNoErr(t, c.RevokeRecipient(f.now(), removedIndex))
	if c.Generation() != 2 || c.Remaining() != total {
		t.Fatalf("generation %d, remaining %d", c.Generation(), c.Remaining())
	}
	if len(c.Cutovers()) != 1 || len(c.Cutovers()[0].Entries) != total {
		t.Fatalf("cutover lists: %d", len(c.Cutovers()))
	}
	for k, e := range oldEvents {
		if !bytes.Equal(c.Items()[k].ItemID, e.ItemID) || c.Items()[k].Hash() != e.Hash() {
			t.Fatal("rotating changed an item")
		}
	}
	// Reads keep working through the ladder while nothing has been resealed (PI-13).
	for _, i := range []int{0, 12, 149} {
		p, isDeleted, err := c.ReadItem(keys[i])
		mustNoErr(t, err)
		if (i < deleted) != isDeleted || (!isDeleted && p.Value != fmt.Sprintf("value-%d", i)) {
			t.Fatalf("item %d before resealing: %+v deleted=%v", i, p, isDeleted)
		}
	}

	var sizes []int
	for {
		events, remaining, err := c.ResealBatch(f.now(), MaxResealBatch)
		mustNoErr(t, err)
		sizes = append(sizes, len(events))
		if len(events) > MaxResealBatch {
			t.Fatalf("a batch of %d exceeds the commit limit", len(events))
		}
		for _, e := range events {
			if e.Kind != recordchain.KindRekey || e.PolicyGeneration != 2 || e.Live() == (e.HasBody() == false) {
				t.Fatalf("rekey event: kind %s gen %d body %v", e.Kind, e.PolicyGeneration, e.HasBody())
			}
		}
		if remaining == 0 {
			break
		}
		// Mid-way, resealed and unresealed items both read.
		for _, i := range []int{20, 100} {
			if _, _, err := c.ReadItem(keys[i]); err != nil {
				t.Fatalf("mid-way read of item %d: %v", i, err)
			}
		}
	}
	if fmt.Sprint(sizes) != "[63 63 24]" {
		t.Fatalf("batches = %v, want [63 63 24]", sizes)
	}
	if c.Remaining() != 0 {
		t.Fatal("rotation did not complete")
	}
	// Tombstones were carried forward as empty rekeys, not dropped or resealed with a body.
	for i := 0; i < deleted; i++ {
		last := c.History(keys[i])
		e := last[len(last)-1]
		if e.Kind != recordchain.KindRekey || e.HasBody() || !e.Deleted() {
			t.Fatalf("tombstone %d: kind %s body %v", i, e.Kind, e.HasBody())
		}
	}

	mustNoErr(t, c.FinishResealing(f.now()))
	if len(c.Cutovers()) != 0 {
		t.Fatal("the cutover list was not dropped")
	}
	// With the lists gone, every item still verifies: the owner rekeys vouch for the past.
	for i, k := range keys {
		p, isDeleted, err := c.ReadItem(k)
		mustNoErr(t, err)
		if (i < deleted) != isDeleted || (!isDeleted && p.Value != fmt.Sprintf("value-%d", i)) {
			t.Fatalf("item %d after resealing: %+v", i, p)
		}
	}
	if err := c.FinishResealing(f.now()); err != nil {
		t.Fatalf("finishing twice: %v", err)
	}
}

func TestRemovedKeyIsRefusedAfterRotation(t *testing.T) {
	t.Parallel()
	f := newOwnedFixture(t)
	c := f.compartment()
	f.enrol(c, "alice-laptop", f.a)
	removed := f.enrol(c, "bob-laptop", f.r)
	key := f.add(c, "token", "v1")
	oldEvent := c.Items()[key]
	hist := c.History(key)

	mustNoErr(t, c.RevokeRecipient(f.now(), removed))
	auth, err := c.Authority()
	mustNoErr(t, err)
	rSigner := RecipientSigner(f.ctx.VaultID, c.ID(), f.r, 0)
	aSigner := RecipientSigner(f.ctx.VaultID, c.ID(), f.a, 0)
	dek1, dek2 := c.DEKs()[1], c.DEKs()[2]
	plain := &ItemPlain{Version: "3", Name: "x", Kind: KindNote, Value: "forged", Created: 1, Modified: 1}
	write := func(s EventSigner, gen uint32, dek []byte) *recordchain.ItemEvent {
		e, err := BuildItemEvent(ItemWrite{VaultID: f.ctx.VaultID, CompartmentID: c.ID(), Item: key, Seq: oldEvent.Seq + 1,
			Prev: oldEvent, BaseSeq: oldEvent.Seq, Kind: recordchain.KindPut, Plain: plain, Generation: gen, DEK: dek, Time: 1, Signer: s})
		mustNoErr(t, err)
		return e
	}
	// Old generation: refused as stale (PI-11). New generation: the removed key is not a slot.
	if err := recordchain.CheckItemWrite(auth, oldEvent, write(rSigner, 1, dek1)); !errors.Is(err, recordchain.ErrStalePolicy) {
		t.Fatalf("removed key at the old generation: %v", err)
	}
	if err := recordchain.CheckItemWrite(auth, oldEvent, write(rSigner, 2, dek2)); !errors.Is(err, recordchain.ErrUnauthorisedItem) {
		t.Fatalf("removed key at the new generation: %v", err)
	}
	if err := recordchain.CheckItemWrite(auth, oldEvent, write(aSigner, 2, dek2)); err != nil {
		t.Fatalf("remaining recipient: %v", err)
	}
	// A forged old-generation successor signed by the removed key is outside the cutover (PI-18),
	// even when a still-active collaborator signs a current-generation event on top of it (PI-47).
	forged := write(rSigner, 1, dek1)
	run := append(slicesClone(hist), forged)
	if _, err := recordchain.VerifyItemRun(auth, c.Cutovers(), nil, run); !errors.Is(err, recordchain.ErrOldGeneration) {
		t.Fatalf("forged successor: %v", err)
	}
	laundered, err := BuildItemEvent(ItemWrite{VaultID: f.ctx.VaultID, CompartmentID: c.ID(), Item: key, Seq: forged.Seq + 1,
		Prev: forged, BaseSeq: forged.Seq, Kind: recordchain.KindPut, Plain: plain, Generation: 2, DEK: dek2, Time: 1, Signer: aSigner})
	mustNoErr(t, err)
	if _, err := recordchain.VerifyItemRun(auth, c.Cutovers(), nil, append(run, laundered)); !errors.Is(err, recordchain.ErrOldGeneration) {
		t.Fatalf("laundered: %v", err)
	}
	// The remaining recipient unwraps the new DEK from its slot and reaches the old one through the
	// ladder; the removed key's retired slot holds no wrap at all.
	for _, s := range c.Header().Slots {
		var fp [crypto.FingerprintSize]byte
		copy(fp[:], s.Fingerprint)
		got, err := crypto.UnwrapCompartmentDEK(f.a.KEM, crypto.CompartmentSlotContext{
			VaultID: f.ctx.VaultID, CompartmentID: c.ID(), Generation: 2, Index: s.Index, Fingerprint: fp}, s.Wrapped)
		mustNoErr(t, err)
		if !bytes.Equal(got, dek2) {
			t.Fatal("the remaining recipient did not receive the new DEK")
		}
		deks, err := crypto.LadderDEKs(got, 2, c.Header().Ladder, f.ctx.VaultID, c.ID())
		mustNoErr(t, err)
		if !bytes.Equal(deks[1], dek1) {
			t.Fatal("the ladder did not lead back to the old DEK")
		}
	}
	// The removed key never learns the new DEK: its slot is retired and holds no wrap.
	for _, s := range c.Header().RetiredSlots {
		if len(s.Wrapped) != 0 || s.RetiredAt != 2 {
			t.Fatalf("retired slot %+v", s)
		}
	}
}

func slicesClone(s []*recordchain.ItemEvent) []*recordchain.ItemEvent {
	return append([]*recordchain.ItemEvent(nil), s...)
}

func TestOverlappingRotations(t *testing.T) {
	t.Parallel()
	f := newOwnedFixture(t)
	c := f.compartment()
	keys := make([]ItemKey, 5)
	for i := range keys {
		keys[i] = f.add(c, "item", fmt.Sprint(i))
	}
	mustNoErr(t, c.RemoveItem(f.now(), keys[0]))

	// Two rotations before any resealing: every item is still below the current generation.
	mustNoErr(t, c.Rotate(f.now()))
	mustNoErr(t, c.Rotate(f.now()))
	if c.Generation() != 3 || c.Remaining() != 5 || len(c.Cutovers()) != 2 {
		t.Fatalf("generation %d remaining %d lists %d", c.Generation(), c.Remaining(), len(c.Cutovers()))
	}
	// Resealing reaches the current generation directly, from generation 1, through the ladder.
	events, remaining, err := c.ResealBatch(f.now(), 2)
	mustNoErr(t, err)
	if len(events) != 2 || remaining != 3 {
		t.Fatalf("batch of %d, remaining %d", len(events), remaining)
	}
	for _, e := range events {
		if e.PolicyGeneration != 3 {
			t.Fatalf("rekey at generation %d, want 3", e.PolicyGeneration)
		}
	}
	// A new rotation while resealing is half done: the first two items are at 3, three are still at 1.
	mustNoErr(t, c.Rotate(f.now()))
	if c.Remaining() != 5 {
		t.Fatalf("remaining after a third rotation = %d, want every item (all are below generation 4)", c.Remaining())
	}
	mustNoErr(t, c.Rotate(f.now()))
	if len(c.Cutovers()) != 4 {
		t.Fatalf("lists = %d", len(c.Cutovers()))
	}
	// A fifth retained list is refused and changes nothing (PI-41).
	head := c.Header().Head()
	if err := c.Rotate(f.now()); !errors.Is(err, ErrTooManyCutovers) {
		t.Fatalf("fifth rotation: %v", err)
	}
	if c.Header().Head() != head || c.Generation() != 5 {
		t.Fatal("a refused rotation changed the header")
	}
	// Everything still reads: items at generations 1 and 3 are covered by their cutover lists.
	for i, k := range keys {
		p, deleted, err := c.ReadItem(k)
		mustNoErr(t, err)
		if (i == 0) != deleted || (!deleted && p.Value != fmt.Sprint(i)) {
			t.Fatalf("item %d: %+v deleted=%v", i, p, deleted)
		}
	}
	if err := c.FinishResealing(f.now()); err == nil {
		t.Fatal("finishing with items outstanding succeeded")
	}
	_, remaining, err = c.ResealBatch(f.now(), MaxResealBatch)
	mustNoErr(t, err)
	if remaining != 0 {
		t.Fatalf("remaining = %d", remaining)
	}
	mustNoErr(t, c.FinishResealing(f.now()))
	mustNoErr(t, c.Rotate(f.now())) // the bound frees once lists are dropped
}

func TestResealBatchReportsIncompleteRotation(t *testing.T) {
	t.Parallel()
	f := newOwnedFixture(t)
	c := f.compartment()
	for i := range 70 {
		_, _, err := c.WriteItem(f.now(), nil, []FieldOp{{
			Type: OpAdd, Name: Strings(fmt.Sprintf("item-%d", i)), Kind: Strings(KindNote), Value: Strings("value"),
		}})
		mustNoErr(t, err)
	}
	mustNoErr(t, c.RevokeRecipient(f.now(), f.enrol(c, "leaver", f.r)))
	initial := c.Remaining()
	if initial == 0 {
		t.Fatal("rotation did not report incomplete resealing")
	}
	events, remaining, err := c.ResealBatch(f.now(), MaxResealBatch)
	mustNoErr(t, err)
	if len(events) > MaxResealBatch {
		t.Fatalf("reseal batch = %d, want <= %d", len(events), MaxResealBatch)
	}
	if remaining != initial-len(events) {
		t.Fatalf("remaining = %d, want %d", remaining, initial-len(events))
	}
}

func TestRekeyMustPreserveThePlaintext(t *testing.T) {
	t.Parallel()
	f := newOwnedFixture(t)
	c := f.compartment()
	key := f.add(c, "token", "original")
	mustNoErr(t, c.Rotate(f.now()))
	_, _, err := c.ResealBatch(f.now(), 10)
	mustNoErr(t, err)
	if p, _, err := c.ReadItem(key); err != nil || p.Value != "original" {
		t.Fatalf("honest rekey: %+v %v", p, err)
	}

	// An owner-signed rekey that silently changes the value is detected (PI-42).
	hostile := f.hostileRekey(c, key, &ItemPlain{Version: "3", Name: "token", Kind: KindNote, Value: "swapped", Created: 1, Modified: 2})
	c.items[key] = hostile
	c.history[key] = append(c.history[key], hostile)
	if _, _, err := c.ReadItem(key); !errors.Is(err, ErrRekeyChanged) {
		t.Fatalf("changed plaintext: %v", err)
	}

	// An empty rekey over a live item is an invalid transition, however it is signed.
	c2 := f.compartment()
	key2 := f.add(c2, "token", "v")
	mustNoErr(t, c2.Rotate(f.now()))
	live := c2.Items()[key2]
	empty, err := BuildItemEvent(ItemWrite{VaultID: f.ctx.VaultID, CompartmentID: c2.ID(), Item: key2, Seq: live.Seq + 1, Prev: live,
		BaseSeq: live.Seq, Kind: recordchain.KindRekey, Generation: 2, Time: 1, Signer: OwnerSigner(f.ctx.Owner, 0)})
	mustNoErr(t, err)
	c2.items[key2] = empty
	c2.history[key2] = append(c2.history[key2], empty)
	if _, _, err := c2.ReadItem(key2); !errors.Is(err, recordchain.ErrInvalidTransition) {
		t.Fatalf("empty rekey after a live item: %v", err)
	}
}

func (f *ownedFixture) hostileRekey(c *OwnedCompartment, key ItemKey, plain *ItemPlain) *recordchain.ItemEvent {
	f.t.Helper()
	prev := c.Items()[key]
	e, err := BuildItemEvent(ItemWrite{VaultID: f.ctx.VaultID, CompartmentID: c.ID(), Item: key, Seq: prev.Seq + 1, Prev: prev,
		BaseSeq: prev.Seq, Kind: recordchain.KindRekey, Plain: plain, Generation: c.Generation(), DEK: c.DEKs()[c.Generation()],
		Time: 1, Signer: OwnerSigner(f.ctx.Owner, 0)})
	mustNoErr(f.t, err)
	return e
}

func TestHeaderSurvivesEveryOperation(t *testing.T) {
	t.Parallel()
	f := newOwnedFixture(t)
	c := f.compartment()
	f.enrol(c, "alice-laptop", f.a)
	key := f.add(c, "token", "v")
	mustNoErr(t, c.Rotate(f.now()))
	_, _, err := c.ResealBatch(f.now(), 5)
	mustNoErr(t, err)
	mustNoErr(t, c.FinishResealing(f.now()))
	mustNoErr(t, c.RenameCompartment(f.now(), "Final"))

	// The header as stored (JSON) is self-contained: it parses, verifies, and an owner reopening it
	// recovers the current DEK and every earlier one.
	data, err := marshalHeader(c)
	mustNoErr(t, err)
	h, err := recordchain.ParseHeader(data)
	mustNoErr(t, err)
	_, err = h.Authority(f.ctx.owners(), 0)
	mustNoErr(t, err)
	dek, err := crypto.UnwrapHeaderOwner(f.ctx.Secret, f.ctx.VaultID, c.ID(), h.PolicyGeneration, h.OwnerWrap.Nonce, h.OwnerWrap.Ciphertext)
	mustNoErr(t, err)
	deks, err := crypto.LadderDEKs(dek, h.PolicyGeneration, h.Ladder, f.ctx.VaultID, c.ID())
	mustNoErr(t, err)
	if len(deks) != 2 || !bytes.Equal(deks[1], c.DEKs()[1]) {
		t.Fatalf("ladder reached %d generations", len(deks))
	}
	plain, err := crypto.OpenHeaderContent(dek, f.ctx.VaultID, c.ID(), h.PolicyGeneration, h.Content.Nonce, h.Content.Ciphertext)
	mustNoErr(t, err)
	content, err := recordchain.ParseHeaderContent(plain)
	mustNoErr(t, err)
	if content.Name != "Final" || len(content.Cutovers) != 0 {
		t.Fatalf("content %+v", content)
	}
	if p, _, err := c.ReadItem(key); err != nil || p.Value != "v" {
		t.Fatalf("read after everything: %+v %v", p, err)
	}
}

func marshalHeader(c *OwnedCompartment) ([]byte, error) { return c.Header().MarshalJSON() }
