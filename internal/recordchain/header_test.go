package recordchain

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/enc"
)

// evSpec describes one owner policy event of a test chain.
type evSpec struct {
	typ     string
	gen     uint32
	epoch   uint32
	payload []byte
	signer  *mldsa.PrivateKey
}

type headerFixture struct {
	*itemFixture
	slotA, slotR, slotC CompartmentSlot
	content             Content
	cutover1            Cutover
}

func newHeaderFixture(t *testing.T) *headerFixture {
	t.Helper()
	f := &headerFixture{itemFixture: newItemFixture(t)}
	slotOf := func(k *mldsa.PrivateKey, index, retiredAt uint32) CompartmentSlot {
		kem := bytes.Repeat([]byte{9}, KEMPublicSize)
		pub := k.PublicKey().Bytes()
		fp := CompartmentFingerprint(f.vault, f.comp, kem, pub)
		s := CompartmentSlot{Index: index, Fingerprint: fp[:], KEMPublic: kem, SigPublic: pub, RetiredAt: retiredAt}
		if retiredAt == 0 {
			s.Wrapped = bytes.Repeat([]byte{0x5a}, 48)
		}
		return s
	}
	f.slotA, f.slotR, f.slotC = slotOf(f.a, 1, 0), slotOf(f.r, 2, 2), slotOf(f.c, 3, 0)
	f.content = Content{Nonce: bytes.Repeat([]byte{0x77}, ItemNonceSize), Ciphertext: bytes.Repeat([]byte{0x88}, headerBucket+ItemTagSize)}
	f.cutover1 = f.cutover(f.owner0, 1, 0, f.event(f.a, 1, nil, KindPut, 1, 0))
	return f
}

func (f *headerFixture) enrol(s CompartmentSlot, gen uint32) evSpec {
	return evSpec{PrivateEventRecipientEnrolled, gen, 0, enc.Enc(enc.U32(s.Index), s.Fingerprint), f.owner0}
}

func (f *headerFixture) revoke(index, gen uint32) evSpec {
	return evSpec{PrivateEventRecipientRevoked, gen, 0, enc.Enc(enc.U32(index)), f.owner0}
}

func (f *headerFixture) rekeyStarted(from, gen uint32, c Cutover) evSpec {
	return evSpec{PrivateEventRekeyStarted, gen, 0, c.RekeyStartedPayload(f.vault, f.comp), f.owner0}
}

// chain signs a chain of owner events, linking each to its predecessor. Each
// event commits the fixture's content.
func (f *headerFixture) chain(specs ...evSpec) []HeaderEvent {
	f.t.Helper()
	content := ItemBodyHash(f.content.Nonce, f.content.Ciphertext)
	var out []HeaderEvent
	var prev [HashSize]byte
	for i, s := range specs {
		e := HeaderEvent{
			Seq: uint64(i), Time: 1796999999 + int64(i), Type: s.typ, Prev: slices.Clone(prev[:]),
			PolicyGeneration: s.gen, OwnerEpoch: s.epoch, ContentSHA256: content[:],
			Payload: s.payload, SignerFingerprint: f.fingerprint(s.signer),
		}
		sig, err := s.signer.SignDeterministic(e.Message(f.vault, f.comp), &mldsa.Options{Context: ItemAuditContext})
		if err != nil {
			f.t.Fatal(err)
		}
		e.Signature = sig
		prev = e.Hash(f.vault, f.comp)
		out = append(out, e)
	}
	return out
}

func (f *headerFixture) created() evSpec {
	return evSpec{PrivateEventCreated, 1, 0, nil, f.owner0}
}

// standardSpecs: created, enrol A and R at 1, revoke R (raising to 2) with its rekey_started, enrol C at 2.
func (f *headerFixture) standardSpecs() []evSpec {
	return []evSpec{
		f.created(), f.enrol(f.slotA, 1), f.enrol(f.slotR, 1),
		f.revoke(2, 2), f.rekeyStarted(1, 2, f.cutover1), f.enrol(f.slotC, 2),
	}
}

func (f *headerFixture) header(specs ...evSpec) *Header {
	f.t.Helper()
	if len(specs) == 0 {
		specs = f.standardSpecs()
	}
	r := f.slotR
	r.Wrapped = nil
	return &Header{
		Format: HeaderFormat, Version: HeaderVersion, VaultID: f.vault[:], CompartmentID: f.comp[:],
		PolicyGeneration: 2, OwnerEpoch: 0,
		Slots:        []CompartmentSlot{f.slotA, f.slotC},
		RetiredSlots: []CompartmentSlot{r},
		OwnerWrap:    PrivateOwnerWrap{Nonce: bytes.Repeat([]byte{1}, ItemNonceSize), Ciphertext: bytes.Repeat([]byte{2}, LadderCiphertextSize)},
		Ladder:       []LadderEntry{{Generation: 1, Nonce: bytes.Repeat([]byte{3}, ItemNonceSize), Ciphertext: bytes.Repeat([]byte{4}, LadderCiphertextSize)}},
		Content:      f.content,
		Audit:        f.chain(specs...),
	}
}

func (f *headerFixture) owners() []OwnerKey { return f.auth.Owners }

func TestHeaderRoundTripAndAuthority(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	h := f.header()
	data, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.VerifyPolicyChain(f.owners()); err != nil {
		t.Fatal(err)
	}
	auth, err := parsed.Authority(f.owners(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if auth.Generation != 2 || len(auth.Slots) != 3 {
		t.Fatalf("authority = %+v", auth)
	}
	// The header's authority accepts C at generation 2 and refuses the removed key R, end to end.
	put := f.event(f.c, 1, nil, KindPut, 2, 0)
	if err := CheckItemWrite(auth, nil, put); err != nil {
		t.Fatalf("C: %v", err)
	}
	if err := CheckItemWrite(auth, nil, f.event(f.r, 1, nil, KindPut, 2, 0)); !errors.Is(err, ErrUnauthorisedItem) {
		t.Fatalf("R at generation 2: %v", err)
	}
	// R signed correctly at generation 1, before its removal, and remains history under a cutover.
	old := f.event(f.r, 1, nil, KindPut, 1, 0)
	if _, err := VerifyItemHead(auth, []Cutover{f.cutover(f.owner0, 1, 0, old)}, old); err != nil {
		t.Fatalf("history: %v", err)
	}
	// A key enrolled only at generation 2 cannot sign at generation 1.
	if _, err := VerifyItemHead(auth, nil, f.event(f.c, 1, nil, KindPut, 1, 0)); err == nil {
		t.Fatal("C must not verify at generation 1")
	}
	// Legacy history survives a round trip untouched.
	h.LegacyChain = []PrivateEvent{{Seq: 0, Type: PrivateEventCreated, Prev: make([]byte, 32), RecordSHA256: make([]byte, 32), SignerFingerprint: make([]byte, 16), Signature: []byte{1}}}
	data, _ = json.Marshal(h)
	again, err := ParseHeader(data)
	if err != nil || len(again.LegacyChain) != 1 || again.LegacyChain[0].Type != PrivateEventCreated {
		t.Fatalf("legacy chain: %v", err)
	}
	if err := again.VerifyPolicyChain(f.owners()); err != nil {
		t.Fatalf("legacy_chain must not affect verification: %v", err)
	}
}

func TestHeaderPolicyChainRules(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	std := f.standardSpecs()
	with := func(mutate func([]evSpec) []evSpec) []evSpec { return mutate(slices.Clone(std)) }
	otherCutover := f.cutover(f.owner0, 1, 0)

	for name, tc := range map[string]struct {
		specs []evSpec
		want  string
	}{
		"a collaborator signs a policy event": {with(func(s []evSpec) []evSpec { s[1].signer = f.a; return s }), "not an owner key"},
		"unknown signer":                      {with(func(s []evSpec) []evSpec { s[1].signer = seedKey(t, 77); return s }), "not an owner key"},
		"created is not first": {with(func(s []evSpec) []evSpec {
			return append([]evSpec{f.enrol(f.slotA, 1)}, s...)
		}), "private_record_created"},
		"created twice":                                 {with(func(s []evSpec) []evSpec { s[2] = f.created(); return s }), "private_record_created"},
		"enrolment at another generation":               {with(func(s []evSpec) []evSpec { s[1].gen = 2; return s }), "enrolment"},
		"revocation that does not raise the generation": {with(func(s []evSpec) []evSpec { s[3].gen = 1; return s }), "revocation"},
		"revocation raising by two":                     {with(func(s []evSpec) []evSpec { s[3].gen = 3; s[4].gen = 3; return s }), "revocation"},
		"revocation without rekey_started": {with(func(s []evSpec) []evSpec {
			return append(s[:4], s[5:]...)
		}), "followed by rekey_started"},
		"revocation at the end of the chain": {with(func(s []evSpec) []evSpec { return s[:4] }), "revocation"},
		"rekey_started with the wrong from-generation": {with(func(s []evSpec) []evSpec {
			s[4].payload = enc.Enc(enc.U32(5), bytes.Repeat([]byte{1}, 32))
			return s
		}), "pair"},
		"rekey_started without a raise": {
			[]evSpec{f.created(), {PrivateEventRekeyStarted, 1, 0, enc.Enc(enc.U32(0), bytes.Repeat([]byte{1}, 32)), f.owner0}}, "pair"},
		"rotation without retiring a key raising by two": {
			[]evSpec{f.created(), {PrivateEventRekeyStarted, 3, 0, f.rekeyStarted(1, 3, otherCutover).payload, f.owner0}}, "pair"},
		"revoking a slot that was never active": {with(func(s []evSpec) []evSpec { s[3] = f.revoke(9, 2); return s }), "was not active"},
		"duplicate slot index":                  {with(func(s []evSpec) []evSpec { s[2] = f.enrol(f.slotA, 1); return s }), "duplicate"},
		"a rename carrying the name": {with(func(s []evSpec) []evSpec {
			return append(s, evSpec{PrivateEventCompartmentRenamed, 2, 0, enc.Enc([]byte("x")), f.owner0})
		}), "rename"},
		"an item event in the header chain": {with(func(s []evSpec) []evSpec { return append(s, evSpec{PrivateEventItemAdded, 2, 0, nil, f.owner0}) }), "unknown event type"},
		"owner epoch decreases": {with(func(s []evSpec) []evSpec {
			s[1].epoch = 1
			return s
		}), "epoch"},
		"a checkpoint that describes another slot set": {with(func(s []evSpec) []evSpec {
			return append(s, evSpec{PrivateEventCheckpoint, 2, 0, enc.Enc(enc.U64(5), make([]byte, 32), enc.U32(2), make([]byte, 32)), f.owner0})
		}), "checkpoint"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := f.header(tc.specs...)
			// Align the header's own fields with the chain so the failure is the chain rule under test.
			last := h.Audit[len(h.Audit)-1]
			h.PolicyGeneration, h.OwnerEpoch = last.PolicyGeneration, last.OwnerEpoch
			h.Ladder = nil
			if h.PolicyGeneration == 0 {
				h.PolicyGeneration = 1
			}
			err := h.VerifyPolicyChain(f.owners())
			if !errors.Is(err, ErrHeaderChain) && !errors.Is(err, ErrInvalidHeader) {
				t.Fatalf("error = %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}

	t.Run("a rotation without retiring a key raises the generation by one", func(t *testing.T) {
		t.Parallel()
		c2 := f.cutover(f.owner0, 2, 0)
		specs := append(f.standardSpecs(), f.rekeyStarted(2, 3, c2))
		h := f.header(specs...)
		h.PolicyGeneration = 3
		if err := h.VerifyPolicyChain(f.owners()); err != nil {
			t.Fatal(err)
		}
		auth, err := h.Authority(f.owners(), 0)
		if err != nil {
			t.Fatal(err)
		}
		// Both rotations are bound to their cutover lists; the first one's list may have been dropped.
		if err := h.CheckCutovers(auth, []Cutover{c2}); err != nil {
			t.Fatalf("bound list: %v", err)
		}
		if err := h.CheckCutovers(auth, []Cutover{f.cutover1, c2}); err != nil {
			t.Fatalf("both lists: %v", err)
		}
	})
	t.Run("a valid checkpoint is accepted", func(t *testing.T) {
		t.Parallel()
		specs := f.standardSpecs()
		prev := f.chain(specs...)
		last := prev[len(prev)-1]
		active := map[uint32][]byte{1: f.slotA.Fingerprint, 3: f.slotC.Fingerprint}
		sum := SlotSetHash(active)
		lastHash := last.Hash(f.vault, f.comp)
		payload := enc.Enc(enc.U64(last.Seq), lastHash[:], enc.U32(2), sum[:])
		specs = append(specs, evSpec{PrivateEventCheckpoint, 2, 0, payload, f.owner0})
		if err := f.header(specs...).VerifyPolicyChain(f.owners()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a tampered event", func(t *testing.T) {
		t.Parallel()
		for name, mutate := range map[string]func(*Header){
			"type":      func(h *Header) { h.Audit[1].Type = PrivateEventCompartmentRenamed },
			"payload":   func(h *Header) { h.Audit[1].Payload = enc.Enc(enc.U32(1), bytes.Repeat([]byte{0}, 16)) },
			"time":      func(h *Header) { h.Audit[2].Time++ },
			"signature": func(h *Header) { h.Audit[2].Signature = bytes.Repeat([]byte{1}, ItemSignatureSize) },
			"prev":      func(h *Header) { h.Audit[2].Prev = bytes.Repeat([]byte{1}, HashSize) },
			"seq":       func(h *Header) { h.Audit[2].Seq = 7 },
			"a dropped event": func(h *Header) {
				h.Audit = slices.Delete(h.Audit, 2, 3)
			},
		} {
			h := f.header()
			mutate(h)
			if err := h.VerifyPolicyChain(f.owners()); !errors.Is(err, ErrHeaderChain) {
				t.Errorf("%s: error = %v", name, err)
			}
		}
	})
	t.Run("the vault and compartment are signed", func(t *testing.T) {
		t.Parallel()
		h := f.header()
		h.VaultID = bytes.Repeat([]byte{0x99}, 16)
		if err := h.VerifyPolicyChain(f.owners()); !errors.Is(err, ErrHeaderChain) {
			t.Fatalf("vault: %v", err)
		}
		h = f.header()
		h.CompartmentID = bytes.Repeat([]byte{0x99}, 16)
		if err := h.VerifyPolicyChain(f.owners()); !errors.Is(err, ErrHeaderChain) {
			t.Fatalf("compartment: %v", err)
		}
	})
}

func TestHeaderCompactionAndCaps(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	active := map[uint32][]byte{1: f.slotA.Fingerprint, 3: f.slotC.Fingerprint}

	t.Run("a chain beginning with a checkpoint verifies", func(t *testing.T) {
		t.Parallel()
		full := f.header()
		covered := full.Audit[len(full.Audit)-1]
		coveredHash := covered.Hash(f.vault, f.comp)
		slotHash := SlotSetHash(active)
		payload := enc.Enc(enc.U64(covered.Seq), coveredHash[:], enc.U32(2), slotHash[:])
		checkpoint := evSpec{PrivateEventCheckpoint, 2, 0, payload, f.owner0}
		specs := append([]evSpec{checkpoint}, evSpec{PrivateEventCompartmentRenamed, 2, 0, nil, f.owner0})
		h := f.header(specs...)
		h.Audit[0].Prev = slices.Clone(coveredHash[:])
		h.Audit[0].Seq = covered.Seq + 1
		h.Audit[0].Signature = nil
		sig, err := f.owner0.SignDeterministic(h.Audit[0].Message(f.vault, f.comp), &mldsa.Options{Context: ItemAuditContext})
		if err != nil {
			t.Fatal(err)
		}
		h.Audit[0].Signature = sig
		checkpointHash := h.Audit[0].Hash(f.vault, f.comp)
		h.Audit[1].Seq = h.Audit[0].Seq + 1
		h.Audit[1].Prev = slices.Clone(checkpointHash[:])
		h.Audit[1].Signature = nil
		sig, err = f.owner0.SignDeterministic(h.Audit[1].Message(f.vault, f.comp), &mldsa.Options{Context: ItemAuditContext})
		if err != nil {
			t.Fatal(err)
		}
		h.Audit[1].Signature = sig
		if err := h.VerifyPolicyChain(f.owners()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("over 256 policy events is rejected", func(t *testing.T) {
		t.Parallel()
		h := f.header()
		h.Audit = make([]HeaderEvent, MaxHeaderEvents+1)
		if err := h.Validate(); err == nil {
			t.Fatal("over-limit policy chain accepted")
		}
	})

	t.Run("active and retired slots are capped at 64", func(t *testing.T) {
		t.Parallel()
		h := f.header()
		h.Slots = make([]CompartmentSlot, 64)
		h.RetiredSlots = []CompartmentSlot{{Index: 65}}
		if err := h.Validate(); err == nil {
			t.Fatal("over-limit slot set accepted")
		}
	})
}

func TestHeaderMustAgreeWithItsChain(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	for name, tc := range map[string]struct {
		mutate func(*Header)
		want   error
	}{
		"generation":             {func(h *Header) { h.PolicyGeneration = 3 }, ErrHeaderChain},
		"owner epoch":            {func(h *Header) { h.OwnerEpoch = 1 }, ErrHeaderChain},
		"sealed content swapped": {func(h *Header) { h.Content.Nonce = bytes.Repeat([]byte{0x01}, ItemNonceSize) }, ErrHeaderChain},
		"ciphertext swapped":     {func(h *Header) { h.Content.Ciphertext = bytes.Repeat([]byte{0x02}, headerBucket+ItemTagSize) }, ErrHeaderChain},
		"extra slot":             {func(h *Header) { s := f.slotA; s.Index = 9; h.Slots = append(h.Slots, s) }, ErrHeaderChain},
		"missing slot":           {func(h *Header) { h.Slots = h.Slots[:1] }, ErrHeaderChain},
		"revoked slot reinstated": {func(h *Header) {
			s := f.slotR
			s.Wrapped = []byte{1}
			s.RetiredAt = 0
			h.Slots = append(h.Slots, s)
			h.RetiredSlots = nil
		}, ErrHeaderChain},
		"wrong retirement": {func(h *Header) { h.RetiredSlots[0].RetiredAt = 3 }, ErrHeaderChain},
		"substituted slot key": {func(h *Header) {
			h.Slots[0].SigPublic = f.owner1.PublicKey().Bytes() // fingerprint no longer binds
		}, ErrHeaderChain},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := f.header()
			tc.mutate(h)
			if _, err := h.Authority(f.owners(), 0); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	t.Run("the verifier's owner epoch may not be below the header's", func(t *testing.T) {
		t.Parallel()
		specs := f.standardSpecs()
		for i := range specs {
			if i >= 1 {
				specs[i].epoch = 1
				specs[i].signer = f.owner1
			}
		}
		h := f.header(specs...)
		h.OwnerEpoch = 1
		owners := []OwnerKey{{0, f.owner0.PublicKey().Bytes()}, {1, f.owner1.PublicKey().Bytes()}}
		if _, err := h.Authority(owners, 0); !errors.Is(err, ErrItemOwnerEpoch) {
			t.Fatalf("error = %v", err)
		}
		if _, err := h.Authority(owners, 1); err != nil {
			t.Fatal(err)
		}
		// With only the epoch-0 key confirmed, an epoch-1 header does not verify at all.
		if _, err := h.Authority(owners[:1], 1); !errors.Is(err, ErrHeaderChain) {
			t.Fatalf("unconfirmed epoch: %v", err)
		}
	})
}

func TestHeaderStructure(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	for name, mutate := range map[string]func(*Header){
		"format":                   func(h *Header) { h.Format = "foreversafe-item" },
		"version":                  func(h *Header) { h.Version = 2 },
		"vault id":                 func(h *Header) { h.VaultID = h.VaultID[:8] },
		"generation zero":          func(h *Header) { h.PolicyGeneration = 0 },
		"owner wrap nonce":         func(h *Header) { h.OwnerWrap.Nonce = h.OwnerWrap.Nonce[:10] },
		"owner wrap ciphertext":    func(h *Header) { h.OwnerWrap.Ciphertext = h.OwnerWrap.Ciphertext[:47] },
		"ladder at the current":    func(h *Header) { h.Ladder[0].Generation = 2 },
		"ladder out of order":      func(h *Header) { h.Ladder = append(h.Ladder, h.Ladder[0]) },
		"ladder ciphertext":        func(h *Header) { h.Ladder[0].Ciphertext = h.Ladder[0].Ciphertext[:20] },
		"content not a bucket":     func(h *Header) { h.Content.Ciphertext = h.Content.Ciphertext[:len(h.Content.Ciphertext)-1] },
		"content nonce":            func(h *Header) { h.Content.Nonce = nil },
		"no policy events":         func(h *Header) { h.Audit = nil },
		"duplicate slot index":     func(h *Header) { h.Slots[1].Index = h.Slots[0].Index },
		"retired slot with a wrap": func(h *Header) { h.RetiredSlots[0].Wrapped = []byte{1} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := f.header()
			mutate(h)
			if err := h.Validate(); !errors.Is(err, ErrInvalidHeader) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	t.Run("unknown fields and duplicate keys", func(t *testing.T) {
		t.Parallel()
		data, _ := json.Marshal(f.header())
		withExtra := append(bytes.TrimSuffix(slices.Clone(data), []byte("}")), []byte(`,"extra":1}`)...)
		if _, err := ParseHeader(withExtra); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("unknown field: %v", err)
		}
		dup := append(bytes.TrimSuffix(slices.Clone(data), []byte("}")), []byte(`,"owner_epoch":1}`)...)
		if _, err := ParseHeader(dup); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("duplicate key: %v", err)
		}
	})
	t.Run("empty lists marshal as arrays", func(t *testing.T) {
		t.Parallel()
		h := f.header()
		h.Slots, h.RetiredSlots, h.Ladder = nil, nil, nil
		data, _ := json.Marshal(h)
		for _, want := range []string{`"slots":[]`, `"retired_slots":[]`, `"ladder":[]`} {
			if !strings.Contains(string(data), want) {
				t.Errorf("missing %s", want)
			}
		}
	})
}

func TestHeaderHeadComparison(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	h := f.header()
	head := h.Head()
	if head.Seq != uint64(len(h.Audit)-1) {
		t.Fatalf("head seq = %d", head.Seq)
	}
	older := f.chain(f.standardSpecs()[:3]...)
	olderHead := HeaderHead{Seq: 2, Hash: older[2].Hash(f.vault, f.comp)}
	preRevocation := f.header(f.standardSpecs()[:3]...) // a replayed header from before the revocation
	forkedSpecs := f.standardSpecs()
	forkedSpecs[2] = f.enrol(f.slotC, 1)
	forked := f.header(forkedSpecs...)

	for _, tc := range []struct {
		name  string
		h     *Header
		saved *HeaderHead
		want  Verdict
	}{
		{"no saved head", h, nil, VerdictNew},
		{"same", h, &head, VerdictSame},
		{"extends", h, &olderHead, VerdictExtends},
		{"replayed pre-revocation header (PI-39)", preRevocation, &head, VerdictRollback},
		{"a different history", forked, &olderHead, VerdictFork},
	} {
		if got := tc.h.CompareHead(tc.saved); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestHeaderCutoverBinding(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	h := f.header()
	auth, err := h.Authority(f.owners(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.CheckCutovers(auth, []Cutover{f.cutover1}); err != nil {
		t.Fatal(err)
	}
	if err := h.CheckCutovers(auth, nil); err != nil {
		t.Fatalf("a dropped list is fine: %v", err)
	}
	other := f.cutover(f.owner0, 1, 0, f.event(f.c, 1, nil, KindPut, 1, 0))
	if err := h.CheckCutovers(auth, []Cutover{other}); !errors.Is(err, ErrCutover) {
		t.Fatalf("a list no event binds: %v", err)
	}
	forgedFlag := f.cutover1
	forgedFlag.Entries = slices.Clone(f.cutover1.Entries)
	forgedFlag.Entries[0].NotPreviouslySeen = 1
	if err := h.CheckCutovers(auth, []Cutover{forgedFlag}); !errors.Is(err, ErrCutover) {
		t.Fatalf("forged flag: %v", err)
	}
	if err := h.CheckCutovers(auth, slices.Repeat([]Cutover{f.cutover1}, MaxRetainedCutovers+1)); !errors.Is(err, ErrCutover) {
		t.Fatalf("a fifth list: %v", err)
	}
	if err := h.CheckCutovers(auth, []Cutover{f.cutover1, f.cutover1}); !errors.Is(err, ErrCutover) {
		t.Fatalf("repeated generation: %v", err)
	}
}

func TestHeaderContent(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	content := HeaderContent{Version: "3", Name: "Team", Description: "d", Policy: json.RawMessage(`{"policy_generation":2}`), Cutovers: []Cutover{f.cutover1}}
	data, err := json.Marshal(content)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHeaderContent(data)
	if err != nil || len(parsed.Cutovers) != 1 || parsed.Cutovers[0].Generation != 1 {
		t.Fatalf("parse: %v", err)
	}
	for name, mutate := range map[string]func(*HeaderContent){
		"version":    func(c *HeaderContent) { c.Version = "2" },
		"empty name": func(c *HeaderContent) { c.Name = "" },
		"no policy":  func(c *HeaderContent) { c.Policy = nil },
		"five lists": func(c *HeaderContent) { c.Cutovers = slices.Repeat(c.Cutovers, 5) },
		"descending": func(c *HeaderContent) { c.Cutovers = append(slices.Clone(c.Cutovers), f.cutover(f.owner0, 0, 0)) },
		"unsorted entries": func(c *HeaderContent) {
			c.Cutovers = []Cutover{{Generation: 1, Entries: []CutoverEntry{{ItemID: bytes.Repeat([]byte{2}, 16), Seq: 1, EventHash: make([]byte, 32)}, {ItemID: bytes.Repeat([]byte{1}, 16), Seq: 1, EventHash: make([]byte, 32)}}, Signature: make([]byte, ItemSignatureSize)}}
		},
	} {
		c := content
		c.Cutovers = slices.Clone(content.Cutovers)
		mutate(&c)
		data, _ := json.Marshal(c)
		if _, err := ParseHeaderContent(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseHeaderContent(append(data[:len(data)-1], []byte(`,"extra":1}`)...)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestHeaderAADsAndSlotSetHash(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	if bytes.Equal(HeaderContentAAD(f.vault, f.comp, 2), LadderAAD(f.vault, f.comp, 2)) {
		t.Fatal("the content and ladder AADs must be domain separated")
	}
	if bytes.Equal(LadderAAD(f.vault, f.comp, 1), LadderAAD(f.vault, f.comp, 2)) ||
		bytes.Equal(HeaderContentAAD(f.vault, f.comp, 1), HeaderContentAAD(f.vault, f.comp, 2)) {
		t.Fatal("AADs must bind the generation")
	}
	other := enc.CompartmentID(bytes.Repeat([]byte{0x77}, 16))
	if bytes.Equal(LadderAAD(f.vault, f.comp, 1), LadderAAD(f.vault, other, 1)) {
		t.Fatal("AAD must bind the compartment")
	}
	a := map[uint32][]byte{3: bytes.Repeat([]byte{3}, 16), 1: bytes.Repeat([]byte{1}, 16)}
	b := map[uint32][]byte{1: bytes.Repeat([]byte{1}, 16), 3: bytes.Repeat([]byte{3}, 16)}
	if SlotSetHash(a) != SlotSetHash(b) {
		t.Fatal("the slot set hash must not depend on map order")
	}
	want := sha256.Sum256(enc.Enc(enc.U32(1), bytes.Repeat([]byte{1}, 16), enc.U32(3), bytes.Repeat([]byte{3}, 16)))
	if SlotSetHash(a) != want {
		t.Fatal("the slot set hash is not SHA-256(enc(u32(index), fingerprint, ...)) in index order")
	}
}

func TestHeaderVectors(t *testing.T) {
	t.Parallel()
	f := newHeaderFixture(t)
	h := f.header()
	data, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	lp := func(b []byte) []byte {
		return append([]byte{byte(len(b) >> 24), byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
	}
	be := func(v uint64, n int) []byte {
		out := make([]byte, n)
		for i := range out {
			out[n-1-i] = byte(v >> (8 * i))
		}
		return out
	}
	// The revocation event (seq 3), rebuilt field by field, pins the layout of docs/format.md 15.3.
	e := h.Audit[3]
	var want []byte
	for _, field := range [][]byte{
		[]byte("foreversafe/v3/header-event"), f.vault[:], f.comp[:], be(e.Seq, 8), be(uint64(e.Time), 8), e.Prev,
		[]byte("private_recipient_revoked"), be(uint64(e.PolicyGeneration), 4), be(uint64(e.OwnerEpoch), 4), e.ContentSHA256,
		e.Payload, e.SignerFingerprint,
	} {
		want = append(want, lp(field)...)
	}
	if !bytes.Equal(e.Message(f.vault, f.comp), want) {
		t.Fatalf("header event layout differs from docs/format.md 15.3:\n got %x\nwant %x", e.Message(f.vault, f.comp), want)
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	head := h.Head()
	for name, got := range map[string]string{
		"revocation message sha256": sum(e.Message(f.vault, f.comp)),
		"policy chain head":         hex.EncodeToString(head.Hash[:]),
		"header json sha256":        sum(data),
		"content aad":               hex.EncodeToString(HeaderContentAAD(f.vault, f.comp, 2)),
		"ladder aad":                hex.EncodeToString(LadderAAD(f.vault, f.comp, 1)),
	} {
		wantHex, ok := headerVectors[name]
		if !ok {
			t.Errorf("%q: %s", name, got)
			continue
		}
		if got != wantHex {
			t.Errorf("%s = %s, want %s", name, got, wantHex)
		}
	}
}

// headerVectors pin a header with a ladder entry and a policy chain for the fixture keys.
var headerVectors = map[string]string{
	"revocation message sha256": "3096b362c5c50af4de790d4d7cf8182b5f05db71c2ef7c529331bad39859290d",
	"policy chain head":         "344e55ca544da7f2b820206354525c709c24a791d26523758f5bc879b75d07f2",
	"header json sha256":        "e8a75831f67ee2155c9571045691681711bfcdfb3e62898bd19e756d1d4902ea",
	"content aad":               "00000015666f7265766572736166652f76332f686561646572000000101111111111111111111111111111111100000010222222222222222222222222222222220000000400000002",
	"ladder aad":                "00000015666f7265766572736166652f76332f6c6164646572000000101111111111111111111111111111111100000010222222222222222222222222222222220000000400000001",
}
