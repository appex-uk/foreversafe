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

// itemFixture is a compartment with an owner (two epochs), an active
// collaborator A, a collaborator R removed at generation 2 and a collaborator
// C enrolled at generation 2. The header is at generation 2.
type itemFixture struct {
	t        *testing.T
	vault    enc.VaultID
	comp     enc.CompartmentID
	owner0   *mldsa.PrivateKey
	owner1   *mldsa.PrivateKey
	a, r, c  *mldsa.PrivateKey
	auth     *ItemAuthority
	item     [ItemIDSize]byte
	bodyFill byte
}

func seedKey(t *testing.T, seed byte) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newItemFixture(t *testing.T) *itemFixture {
	t.Helper()
	f := &itemFixture{t: t, bodyFill: 7}
	f.vault = enc.VaultID(bytes.Repeat([]byte{0x11}, 16))
	f.comp = enc.CompartmentID(bytes.Repeat([]byte{0x22}, 16))
	f.item = [ItemIDSize]byte(bytes.Repeat([]byte{0x33}, 16))
	f.owner0, f.owner1 = seedKey(t, 1), seedKey(t, 2)
	f.a, f.r, f.c = seedKey(t, 3), seedKey(t, 4), seedKey(t, 5)
	slot := func(k *mldsa.PrivateKey, added, retired uint32) SlotKey {
		pub := k.PublicKey().Bytes()
		fp := CompartmentFingerprint(f.vault, f.comp, bytes.Repeat([]byte{9}, KEMPublicSize), pub)
		return SlotKey{Fingerprint: fp[:], SigPublic: pub, AddedGeneration: added, RetiredGeneration: retired}
	}
	f.auth = &ItemAuthority{
		VaultID: f.vault, CompartmentID: f.comp, Generation: 2, OwnerEpoch: 0,
		Owners: []OwnerKey{{0, f.owner0.PublicKey().Bytes()}},
		Slots:  []SlotKey{slot(f.a, 1, 0), slot(f.r, 1, 2), slot(f.c, 2, 0)},
	}
	return f
}

func (f *itemFixture) fingerprint(k *mldsa.PrivateKey) []byte {
	if k == f.owner0 || k == f.owner1 {
		fp := privateOwnerFingerprint(k.PublicKey().Bytes())
		return fp[:]
	}
	fp := CompartmentFingerprint(f.vault, f.comp, bytes.Repeat([]byte{9}, KEMPublicSize), k.PublicKey().Bytes())
	return fp[:]
}

// event builds and signs an item event. prev may be nil for seq 1.
func (f *itemFixture) event(k *mldsa.PrivateKey, seq uint64, prev *ItemEvent, kind string, gen, epoch uint32) *ItemEvent {
	f.t.Helper()
	e := &ItemEvent{
		Format: ItemFormat, Version: ItemVersion, VaultID: f.vault[:], CompartmentID: f.comp[:], ItemID: f.item[:],
		Seq: seq, Time: 1796999999 + int64(seq), Prev: make([]byte, HashSize), PolicyGeneration: gen, OwnerEpoch: epoch,
		BaseSeq: seq - 1, Kind: kind, OpIDs: []enc.Bytes{bytes.Repeat([]byte{byte(seq)}, OpIDSize)},
		SignerFingerprint: f.fingerprint(k),
	}
	if prev != nil {
		h := prev.Hash()
		e.Prev = h[:]
	}
	if kind == KindTombstone {
		e.Nonce, e.Ciphertext = enc.Bytes{}, enc.Bytes{}
	} else {
		e.Nonce = bytes.Repeat([]byte{f.bodyFill}, ItemNonceSize)
		e.Ciphertext = bytes.Repeat([]byte{byte(seq)}, ItemBucket+ItemTagSize)
	}
	f.sign(k, e)
	return e
}

// emptyRekey builds an owner rekey with no body (a tombstone carried forward).
func (f *itemFixture) emptyRekey(k *mldsa.PrivateKey, seq uint64, prev *ItemEvent, gen, epoch uint32) *ItemEvent {
	e := f.event(k, seq, prev, KindRekey, gen, epoch)
	e.Nonce, e.Ciphertext = enc.Bytes{}, enc.Bytes{}
	f.sign(k, e)
	return e
}

func (f *itemFixture) sign(k *mldsa.PrivateKey, e *ItemEvent) {
	f.t.Helper()
	sum := ItemBodyHash(e.Nonce, e.Ciphertext)
	e.BodySHA256 = sum[:]
	sig, err := k.SignDeterministic(e.Message(), &mldsa.Options{Context: ItemAuditContext})
	if err != nil {
		f.t.Fatal(err)
	}
	e.Signature = sig
}

func (f *itemFixture) cutover(k *mldsa.PrivateKey, gen, epoch uint32, events ...*ItemEvent) Cutover {
	f.t.Helper()
	c := Cutover{Generation: gen, OwnerEpoch: epoch}
	for _, e := range events {
		h := e.Hash()
		c.Entries = append(c.Entries, CutoverEntry{ItemID: e.ItemID, Seq: e.Seq, EventHash: h[:]})
	}
	slices.SortFunc(c.Entries, func(x, y CutoverEntry) int { return bytes.Compare(x.ItemID, y.ItemID) })
	sig, err := k.SignDeterministic(c.SignedBytes(f.vault, f.comp), &mldsa.Options{Context: CutoverContext})
	if err != nil {
		f.t.Fatal(err)
	}
	c.Signature = sig
	return c
}

func mustJSON(t *testing.T, e *ItemEvent) []byte {
	t.Helper()
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestItemEventParsing(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	good := f.event(f.a, 1, nil, KindPut, 1, 0)
	parsed, err := ParseItemEvent(mustJSON(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Hash() != good.Hash() || parsed.ObjectID() != "item.22222222-2222-2222-2222-222222222222."+strings.Repeat("33", 16) {
		t.Fatalf("round trip changed the event: %s", parsed.ObjectID())
	}

	mutations := map[string]func(*ItemEvent){
		"wrong format":        func(e *ItemEvent) { e.Format = "foreversafe-vault" },
		"wrong version":       func(e *ItemEvent) { e.Version = 2 },
		"short vault id":      func(e *ItemEvent) { e.VaultID = e.VaultID[:15] },
		"short item id":       func(e *ItemEvent) { e.ItemID = e.ItemID[:15] },
		"short signature":     func(e *ItemEvent) { e.Signature = e.Signature[:100] },
		"zero seq":            func(e *ItemEvent) { e.Seq = 0 },
		"seq beyond 2^53-1":   func(e *ItemEvent) { e.Seq = MaxItemSeq + 1 },
		"base_seq not below":  func(e *ItemEvent) { e.BaseSeq = e.Seq },
		"negative time":       func(e *ItemEvent) { e.Time = -1 },
		"seq 1 with prev":     func(e *ItemEvent) { e.Prev = bytes.Repeat([]byte{1}, HashSize) },
		"too many op_ids":     func(e *ItemEvent) { e.OpIDs = make([]enc.Bytes, MaxOpIDs+1) },
		"short op_id":         func(e *ItemEvent) { e.OpIDs = []enc.Bytes{{1, 2, 3}} },
		"repeated op_id":      func(e *ItemEvent) { e.OpIDs = []enc.Bytes{bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{1}, 16)} },
		"unknown kind":        func(e *ItemEvent) { e.Kind = "delete" },
		"put without body":    func(e *ItemEvent) { e.Nonce, e.Ciphertext = nil, nil },
		"tombstone with body": func(e *ItemEvent) { e.Kind = KindTombstone },
		"short nonce":         func(e *ItemEvent) { e.Nonce = e.Nonce[:23] },
		"unbucketed body":     func(e *ItemEvent) { e.Ciphertext = e.Ciphertext[:len(e.Ciphertext)-1] },
		"body over 2 MiB":     func(e *ItemEvent) { e.Ciphertext = make([]byte, MaxItemCiphertext+ItemBucket) },
		"body without nonce":  func(e *ItemEvent) { e.Nonce = nil },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := f.event(f.a, 1, nil, KindPut, 1, 0)
			mutate(e)
			if _, err := ParseItemEvent(mustJSON(t, e)); !errors.Is(err, ErrInvalidItem) {
				t.Fatalf("error = %v, want ErrInvalidItem", err)
			}
		})
	}

	t.Run("seq 2 with zero prev", func(t *testing.T) {
		t.Parallel()
		e := f.event(f.a, 2, nil, KindPut, 1, 0)
		if _, err := ParseItemEvent(mustJSON(t, e)); !errors.Is(err, ErrInvalidItem) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("unknown field and duplicate key", func(t *testing.T) {
		t.Parallel()
		data := mustJSON(t, good)
		withExtra := append(bytes.TrimSuffix(slices.Clone(data), []byte("}")), []byte(`,"extra":1}`)...)
		if _, err := ParseItemEvent(withExtra); !errors.Is(err, ErrInvalidItem) {
			t.Fatalf("unknown field: %v", err)
		}
		dup := append(bytes.TrimSuffix(slices.Clone(data), []byte("}")), []byte(`,"seq":1}`)...)
		if _, err := ParseItemEvent(dup); !errors.Is(err, ErrInvalidItem) {
			t.Fatalf("duplicate key: %v", err)
		}
	})
	t.Run("empty rekey and tombstone are bodiless", func(t *testing.T) {
		t.Parallel()
		tomb := f.event(f.a, 2, good, KindTombstone, 1, 0)
		rk := f.emptyRekey(f.owner0, 3, tomb, 2, 0)
		for _, e := range []*ItemEvent{tomb, rk} {
			if _, err := ParseItemEvent(mustJSON(t, e)); err != nil {
				t.Fatalf("%s: %v", e.Kind, err)
			}
			if e.Live() || !e.Deleted() {
				t.Fatalf("%s must be deleted", e.Kind)
			}
		}
	})
}

func TestEveryFieldIsAuthenticated(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	// Verify at the event's own generation through a run starting at seq 1.
	first := f.event(f.a, 1, nil, KindPut, 1, 0)
	second := f.event(f.a, 2, first, KindPut, 1, 0)
	listed := f.cutover(f.owner0, 1, 0, second)
	if _, err := VerifyItemRun(f.auth, []Cutover{listed}, nil, []*ItemEvent{first, second}); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	mutations := map[string]func(*ItemEvent){
		"time":      func(e *ItemEvent) { e.Time++ },
		"base_seq":  func(e *ItemEvent) { e.BaseSeq = 0 },
		"epoch":     func(e *ItemEvent) { e.OwnerEpoch = 1 },
		"op_ids":    func(e *ItemEvent) { e.OpIDs = []enc.Bytes{bytes.Repeat([]byte{0xee}, OpIDSize)} },
		"signer":    func(e *ItemEvent) { e.SignerFingerprint = f.fingerprint(f.c) },
		"kind":      func(e *ItemEvent) { e.Kind = KindRekey },
		"prev":      func(e *ItemEvent) { e.Prev = bytes.Repeat([]byte{0xaa}, HashSize) },
		"item id":   func(e *ItemEvent) { e.ItemID = bytes.Repeat([]byte{0x44}, ItemIDSize) },
		"signature": func(e *ItemEvent) { e.Signature = bytes.Repeat([]byte{1}, ItemSignatureSize) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := *second
			mutate(&e)
			if _, err := VerifyItemRun(f.auth, []Cutover{listed}, nil, []*ItemEvent{first, &e}); err == nil {
				t.Fatalf("changing %s was not detected", name)
			}
		})
	}
	t.Run("nonce and ciphertext are covered through body_sha256", func(t *testing.T) {
		t.Parallel()
		for name, mutate := range map[string]func(*ItemEvent){
			"nonce":      func(e *ItemEvent) { e.Nonce = bytes.Repeat([]byte{0xbb}, ItemNonceSize) },
			"ciphertext": func(e *ItemEvent) { e.Ciphertext = bytes.Repeat([]byte{0xbb}, ItemBucket+ItemTagSize) },
		} {
			e := *second
			mutate(&e)
			if err := e.CheckBody(); !errors.Is(err, ErrBodyHash) {
				t.Fatalf("%s: %v", name, err)
			}
			if _, err := VerifyItemRun(f.auth, []Cutover{listed}, nil, []*ItemEvent{first, &e}); !errors.Is(err, ErrBodyHash) {
				t.Fatalf("%s through verification: %v", name, err)
			}
		}
	})
	t.Run("the hash still binds an event whose body hash is recomputed", func(t *testing.T) {
		t.Parallel()
		e := *second
		e.Ciphertext = bytes.Repeat([]byte{0xcc}, ItemBucket+ItemTagSize)
		sum := ItemBodyHash(e.Nonce, e.Ciphertext)
		e.BodySHA256 = sum[:] // a body swap with a fixed-up hash but the old signature
		if _, err := VerifyItemRun(f.auth, []Cutover{listed}, nil, []*ItemEvent{first, &e}); !errors.Is(err, ErrItemSignature) {
			t.Fatalf("error = %v, want ErrItemSignature", err)
		}
	})
}

func TestCheckItemWrite(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	put1 := f.event(f.c, 1, nil, KindPut, 2, 0)
	tomb := f.event(f.c, 2, put1, KindTombstone, 2, 0)

	for _, tc := range []struct {
		name   string
		stored *ItemEvent
		next   func() *ItemEvent
		want   error
		code   string
	}{
		{"create", nil, func() *ItemEvent { return put1 }, nil, ""},
		{"update", put1, func() *ItemEvent { return f.event(f.a, 2, put1, KindPut, 2, 0) }, nil, ""},
		{"tombstone", put1, func() *ItemEvent { return tomb }, nil, ""},
		{"restore after tombstone", tomb, func() *ItemEvent { return f.event(f.a, 3, tomb, KindPut, 2, 0) }, nil, ""},
		{"owner empty rekey after tombstone", tomb, func() *ItemEvent { return f.emptyRekey(f.owner0, 3, tomb, 2, 0) }, nil, ""},
		{"owner rekey after put", put1, func() *ItemEvent { return f.event(f.owner0, 2, put1, KindRekey, 2, 0) }, nil, ""},
		{"create with seq 2", nil, func() *ItemEvent { return f.event(f.c, 2, put1, KindPut, 2, 0) }, ErrItemNotExtension, "chain_not_extension"},
		{"skipped seq", put1, func() *ItemEvent { return f.event(f.c, 3, put1, KindPut, 2, 0) }, ErrItemNotExtension, "chain_not_extension"},
		{"wrong prev", put1, func() *ItemEvent { return f.event(f.c, 2, tomb, KindPut, 2, 0) }, ErrItemNotExtension, "chain_not_extension"},
		{"repeat of the stored event", put1, func() *ItemEvent { return put1 }, ErrItemNotExtension, "chain_not_extension"},
		{"old generation", put1, func() *ItemEvent { return f.event(f.a, 2, put1, KindPut, 1, 0) }, ErrStalePolicy, "stale_policy"},
		{"future generation", put1, func() *ItemEvent { return f.event(f.a, 2, put1, KindPut, 3, 0) }, ErrStalePolicy, "stale_policy"},
		{"removed key at the current generation", put1, func() *ItemEvent { return f.event(f.r, 2, put1, KindPut, 2, 0) }, ErrUnauthorisedItem, "unauthorised_signer"},
		{"unknown signer", put1, func() *ItemEvent { return f.event(seedKey(t, 99), 2, put1, KindPut, 2, 0) }, ErrUnauthorisedItem, "unauthorised_signer"},
		{"collaborator rekey", put1, func() *ItemEvent { return f.event(f.a, 2, put1, KindRekey, 2, 0) }, ErrUnauthorisedItem, "unauthorised_signer"},
		{"owner epoch above current", put1, func() *ItemEvent { return f.event(f.owner0, 2, put1, KindPut, 2, 1) }, ErrItemOwnerEpoch, "owner_epoch_stale"},
		{"empty rekey after a live put", put1, func() *ItemEvent { return f.emptyRekey(f.owner0, 2, put1, 2, 0) }, ErrInvalidTransition, "invalid_transition"},
		{"body rekey after a tombstone", tomb, func() *ItemEvent { return f.event(f.owner0, 3, tomb, KindRekey, 2, 0) }, ErrInvalidTransition, "invalid_transition"},
		{"tombstone as a first event", nil, func() *ItemEvent { return f.event(f.c, 1, nil, KindTombstone, 2, 0) }, ErrInvalidTransition, "invalid_transition"},
		{"substituted nonce", put1, func() *ItemEvent {
			e := f.event(f.a, 2, put1, KindPut, 2, 0)
			e.Nonce = bytes.Repeat([]byte{0xdd}, ItemNonceSize)
			return e
		}, ErrBodyHash, "body_hash_mismatch"},
		{"another item", put1, func() *ItemEvent {
			other := *f
			other.item = [ItemIDSize]byte(bytes.Repeat([]byte{0x55}, 16))
			return other.event(f.a, 2, put1, KindPut, 2, 0)
		}, ErrInvalidItem, "invalid_object"},
		{"another compartment", put1, func() *ItemEvent {
			other := *f
			other.comp = enc.CompartmentID(bytes.Repeat([]byte{0x66}, 16))
			return other.event(f.a, 2, put1, KindPut, 2, 0)
		}, ErrInvalidItem, "invalid_object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckItemWrite(f.auth, tc.stored, tc.next())
			if tc.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, tc.want) || ItemErrorCode(err) != tc.code {
				t.Fatalf("error = %v (code %q), want %v (%s)", err, ItemErrorCode(err), tc.want, tc.code)
			}
		})
	}

	t.Run("an owner event must carry the current epoch", func(t *testing.T) {
		t.Parallel()
		auth := *f.auth
		auth.OwnerEpoch = 1
		auth.Owners = []OwnerKey{{0, f.owner0.PublicKey().Bytes()}, {1, f.owner1.PublicKey().Bytes()}}
		old := f.event(f.owner0, 2, put1, KindPut, 2, 0)
		if err := CheckItemWrite(&auth, put1, old); !errors.Is(err, ErrItemOwnerEpoch) {
			t.Fatalf("old epoch: %v", err)
		}
		if err := CheckItemWrite(&auth, put1, f.event(f.owner1, 2, put1, KindPut, 2, 1)); err != nil {
			t.Fatalf("current epoch: %v", err)
		}
		// A collaborator pinned to an older epoch is informational only.
		if err := CheckItemWrite(&auth, put1, f.event(f.a, 2, put1, KindPut, 2, 0)); err != nil {
			t.Fatalf("collaborator: %v", err)
		}
	})
}

func TestCompareHead(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	e1 := f.event(f.a, 1, nil, KindPut, 2, 0)
	e2 := f.event(f.a, 2, e1, KindPut, 2, 0)
	e3 := f.event(f.a, 3, e2, KindPut, 2, 0)
	e4 := f.event(f.a, 4, e3, KindPut, 2, 0)
	fork2 := f.event(f.c, 2, e1, KindPut, 2, 0)
	head := e2.Head()
	for _, tc := range []struct {
		name  string
		saved *ItemHead
		e     *ItemEvent
		want  Verdict
	}{
		{"no saved head", nil, e2, VerdictNew},
		{"same", &head, e2, VerdictSame},
		{"extends", &head, e3, VerdictExtends},
		{"jump", &head, e4, VerdictJump},
		{"rollback", &head, e1, VerdictRollback},
		{"fork at the saved seq", &head, fork2, VerdictFork},
		{"successor of another event", &head, f.event(f.a, 3, fork2, KindPut, 2, 0), VerdictFork},
	} {
		if got := CompareHead(tc.saved, tc.e); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// chain builds A's puts at generation 1, then owner rekey and collaborator
// events at generation 2.
func TestVerifyItemRunAcrossARotation(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	e1 := f.event(f.a, 1, nil, KindPut, 1, 0)
	e2 := f.event(f.a, 2, e1, KindPut, 1, 0)
	rekey := f.event(f.owner0, 3, e2, KindRekey, 2, 0)
	e4 := f.event(f.c, 4, rekey, KindPut, 2, 0)
	cut := f.cutover(f.owner0, 1, 0, e2)

	t.Run("legitimate chain with the cutover list", func(t *testing.T) {
		t.Parallel()
		head, err := VerifyItemRun(f.auth, []Cutover{cut}, nil, []*ItemEvent{e1, e2, rekey, e4})
		if err != nil || head != e4.Head() {
			t.Fatalf("head %v, error %v", head, err)
		}
	})
	t.Run("the cutover list was dropped; the owner rekey vouches for the past", func(t *testing.T) {
		t.Parallel()
		if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{e1, e2, rekey, e4}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("an offline client extends its saved head over a rotation", func(t *testing.T) {
		t.Parallel()
		saved := e1.Head()
		if _, err := VerifyItemRun(f.auth, nil, &saved, []*ItemEvent{e2, rekey, e4}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a removed key's successor outside the cutover is refused (PI-18)", func(t *testing.T) {
		t.Parallel()
		forged := f.event(f.r, 3, e2, KindPut, 1, 0)
		_, err := VerifyItemRun(f.auth, []Cutover{cut}, nil, []*ItemEvent{e1, e2, forged})
		if !errors.Is(err, ErrOldGeneration) {
			t.Fatalf("error = %v, want ErrOldGeneration", err)
		}
	})
	t.Run("an active collaborator cannot launder a forged event (PI-47)", func(t *testing.T) {
		t.Parallel()
		forged := f.event(f.r, 3, e2, KindPut, 1, 0)
		laundered := f.event(f.c, 4, forged, KindPut, 2, 0)
		_, err := VerifyItemRun(f.auth, []Cutover{cut}, nil, []*ItemEvent{e1, e2, forged, laundered})
		if !errors.Is(err, ErrOldGeneration) {
			t.Fatalf("error = %v, want ErrOldGeneration", err)
		}
		// Even without a cutover list at all, only an owner rekey could vouch.
		if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{e1, e2, forged, laundered}); !errors.Is(err, ErrOldGeneration) {
			t.Fatalf("without a cutover: %v", err)
		}
	})
	t.Run("a forged successor under an owner rekey is a fork, not an ancestor", func(t *testing.T) {
		t.Parallel()
		forged := f.event(f.r, 3, e2, KindPut, 1, 0)
		forkedRekey := f.event(f.owner0, 4, forged, KindRekey, 2, 0)
		// The owner never signed a rekey over the forged event; if it did, the owner vouched for it.
		if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{e1, e2, forged, forkedRekey}); err != nil {
			t.Fatalf("an owner rekey is the owner's own statement: %v", err)
		}
		// A client that already saved the genuine seq 3 sees a fork.
		saved := rekey.Head()
		if _, err := VerifyItemRun(f.auth, nil, &saved, []*ItemEvent{forkedRekey}); !errors.Is(err, ErrItemFork) {
			t.Fatalf("error = %v, want ErrItemFork", err)
		}
	})
	t.Run("rollback and fork against the saved head", func(t *testing.T) {
		t.Parallel()
		saved := rekey.Head()
		if _, err := VerifyItemRun(f.auth, nil, &saved, []*ItemEvent{e2}); !errors.Is(err, ErrItemRollback) {
			t.Fatalf("rollback: %v", err)
		}
		other := f.event(f.c, 4, f.event(f.c, 3, e2, KindPut, 1, 0), KindPut, 2, 0)
		if _, err := VerifyItemRun(f.auth, nil, &saved, []*ItemEvent{other}); !errors.Is(err, ErrItemFork) {
			t.Fatalf("fork: %v", err)
		}
	})
	t.Run("an unanchored run must start at seq 1", func(t *testing.T) {
		t.Parallel()
		if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{rekey, e4}); !errors.Is(err, ErrItemNotExtension) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("a broken link", func(t *testing.T) {
		t.Parallel()
		if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{e1, rekey}); !errors.Is(err, ErrItemNotExtension) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("generation never decreases", func(t *testing.T) {
		t.Parallel()
		down := f.event(f.a, 5, e4, KindPut, 1, 0)
		if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{e1, e2, rekey, e4, down}); !errors.Is(err, ErrStalePolicy) {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("a forged cutover list is rejected", func(t *testing.T) {
		t.Parallel()
		forged := cut
		forged.Entries = slices.Clone(cut.Entries)
		forged.Entries[0].NotPreviouslySeen = 1 // the flag is signed
		if _, err := VerifyItemRun(f.auth, []Cutover{forged}, nil, []*ItemEvent{e1, e2}); !errors.Is(err, ErrCutover) {
			t.Fatalf("flag: %v", err)
		}
		bySlot := f.cutover(f.a, 1, 0, e2) // signed by a collaborator, not the owner key
		if _, err := VerifyItemRun(f.auth, []Cutover{bySlot}, nil, []*ItemEvent{e1, e2}); !errors.Is(err, ErrCutover) {
			t.Fatalf("collaborator-signed: %v", err)
		}
	})
	t.Run("a cutover entry does not vouch for a different event at the same seq", func(t *testing.T) {
		t.Parallel()
		other := f.event(f.r, 2, e1, KindPut, 1, 0)
		_, err := VerifyItemRun(f.auth, []Cutover{cut}, nil, []*ItemEvent{e1, other})
		if !errors.Is(err, ErrOldGeneration) {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestItemKindTransitionsInARun(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	put := f.event(f.c, 1, nil, KindPut, 2, 0)
	tomb := f.event(f.c, 2, put, KindTombstone, 2, 0)
	if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{put, tomb, f.emptyRekey(f.owner0, 3, tomb, 2, 0)}); err != nil {
		t.Fatalf("tombstone carried forward: %v", err)
	}
	if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{put, tomb, f.event(f.owner0, 3, tomb, KindRekey, 2, 0)}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("body rekey after a tombstone: %v", err)
	}
	if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{put, f.emptyRekey(f.owner0, 2, put, 2, 0)}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("empty rekey after a put: %v", err)
	}
	if _, err := VerifyItemRun(f.auth, nil, nil, []*ItemEvent{f.event(f.c, 1, nil, KindTombstone, 2, 0)}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("tombstone first: %v", err)
	}
}

func TestVerifyItemHeadWithoutHistory(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	old := f.event(f.a, 7, f.event(f.a, 6, nil, KindPut, 1, 0), KindPut, 1, 0)
	current := f.event(f.c, 9, f.event(f.c, 8, nil, KindPut, 2, 0), KindPut, 2, 0)
	rekey := f.event(f.owner0, 8, f.event(f.a, 7, nil, KindPut, 1, 0), KindRekey, 2, 0)

	if head, err := VerifyItemHead(f.auth, nil, current); err != nil || head != current.Head() {
		t.Fatalf("current generation: %v", err)
	}
	if _, err := VerifyItemHead(f.auth, nil, old); !errors.Is(err, ErrOldGeneration) {
		t.Fatalf("unlisted old generation: %v", err)
	}
	if _, err := VerifyItemHead(f.auth, []Cutover{f.cutover(f.owner0, 1, 0, old)}, old); err != nil {
		t.Fatalf("listed old generation: %v", err)
	}
	if _, err := VerifyItemHead(f.auth, nil, rekey); err != nil {
		t.Fatalf("owner rekey at the current generation: %v", err)
	}
}

func TestOwnerEpochOfANewHead(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	auth := *f.auth
	auth.OwnerEpoch = 1
	auth.Owners = []OwnerKey{{0, f.owner0.PublicKey().Bytes()}, {1, f.owner1.PublicKey().Bytes()}}
	first := f.event(f.owner0, 1, nil, KindPut, 2, 0)
	second := f.event(f.owner0, 2, first, KindPut, 2, 0)

	if _, err := VerifyItemRun(&auth, nil, nil, []*ItemEvent{first, second}); !errors.Is(err, ErrOldGeneration) {
		t.Fatalf("a new head signed at an older owner epoch needs a cutover: %v", err)
	}
	// Owner replacement needs a cutover for every compartment (docs/item-objects.md 4, step 3); the
	// cutover list names the generation being left, so give the header one more generation.
	auth.Generation = 3
	listed := f.cutover(f.owner1, 2, 1, second)
	if _, err := VerifyItemRun(&auth, []Cutover{listed}, nil, []*ItemEvent{first, second}); err != nil {
		t.Fatalf("listed: %v", err)
	}
	// An already verified event is never re-judged: extending the saved head with a current-epoch event is fine.
	saved := second.Head()
	next := f.event(f.owner1, 3, second, KindPut, 3, 1)
	if _, err := VerifyItemRun(&auth, nil, &saved, []*ItemEvent{next}); err != nil {
		t.Fatalf("current-epoch successor: %v", err)
	}
}

func TestCutoverEncoding(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	e1 := f.event(f.a, 1, nil, KindPut, 1, 0)
	other := *f
	other.item = [ItemIDSize]byte(bytes.Repeat([]byte{0x01}, 16))
	e2 := other.event(f.a, 1, nil, KindPut, 1, 0)
	c := f.cutover(f.owner0, 1, 0, e1, e2)
	if err := c.Verify(f.auth); err != nil {
		t.Fatal(err)
	}
	if bytes.Compare(c.Entries[0].ItemID, c.Entries[1].ItemID) >= 0 {
		t.Fatal("entries must be sorted by item id")
	}
	payload := c.RekeyStartedPayload(f.vault, f.comp)
	fields, err := enc.Dec(payload)
	sum := sha256.Sum256(c.SignedBytes(f.vault, f.comp))
	if err != nil || len(fields) != 2 || !bytes.Equal(fields[1], sum[:]) {
		t.Fatalf("rekey_started payload = %x (%v)", payload, err)
	}

	for name, mutate := range map[string]func(*Cutover){
		"unsorted":                          func(c *Cutover) { c.Entries[0], c.Entries[1] = c.Entries[1], c.Entries[0] },
		"duplicate":                         func(c *Cutover) { c.Entries[1] = c.Entries[0] },
		"flag above 1":                      func(c *Cutover) { c.Entries[0].NotPreviouslySeen = 2 },
		"short hash":                        func(c *Cutover) { c.Entries[0].EventHash = c.Entries[0].EventHash[:31] },
		"zero seq":                          func(c *Cutover) { c.Entries[0].Seq = 0 },
		"short signature":                   func(c *Cutover) { c.Signature = c.Signature[:10] },
		"a generation not below the header": func(c *Cutover) { c.Generation = 2 },
		"an unknown epoch":                  func(c *Cutover) { c.OwnerEpoch = 5 },
		"changed generation":                func(c *Cutover) { c.Generation = 0 },
		"dropped entry":                     func(c *Cutover) { c.Entries = c.Entries[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := c
			m.Entries = slices.Clone(c.Entries)
			mutate(&m)
			if err := m.Verify(f.auth); !errors.Is(err, ErrCutover) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	data, err := json.Marshal(c)
	if err != nil || !strings.Contains(string(data), `"flag":0`) {
		t.Fatalf("JSON = %s (%v)", data, err)
	}
}

func TestFoldSlotKeys(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	slotOf := func(k *mldsa.PrivateKey, index uint32, retiredAt uint32) CompartmentSlot {
		kem := bytes.Repeat([]byte{9}, KEMPublicSize)
		pub := k.PublicKey().Bytes()
		fp := CompartmentFingerprint(f.vault, f.comp, kem, pub)
		s := CompartmentSlot{Index: index, Fingerprint: fp[:], KEMPublic: kem, SigPublic: pub, RetiredAt: retiredAt}
		if retiredAt == 0 {
			s.Wrapped = []byte{1}
		}
		return s
	}
	aSlot, rSlot, cSlot := slotOf(f.a, 1, 0), slotOf(f.r, 2, 2), slotOf(f.c, 3, 0)
	enrol := func(s CompartmentSlot, gen uint32) PrivateEvent {
		return PrivateEvent{Type: PrivateEventRecipientEnrolled, PolicyGeneration: gen, Payload: enc.Enc(enc.U32(s.Index), s.Fingerprint)}
	}
	revoke := func(index, gen uint32) PrivateEvent {
		return PrivateEvent{Type: PrivateEventRecipientRevoked, PolicyGeneration: gen, Payload: enc.Enc(enc.U32(index))}
	}
	audit := []PrivateEvent{enrol(aSlot, 1), enrol(rSlot, 1), revoke(2, 2), enrol(cSlot, 2)}

	keys, err := FoldSlotKeys(f.vault, f.comp, audit, []CompartmentSlot{aSlot, cSlot}, []CompartmentSlot{rSlot})
	if err != nil {
		t.Fatal(err)
	}
	byFP := map[string]SlotKey{}
	for _, k := range keys {
		byFP[string(k.Fingerprint)] = k
	}
	a, r, c := byFP[string(aSlot.Fingerprint)], byFP[string(rSlot.Fingerprint)], byFP[string(cSlot.Fingerprint)]
	if !a.ActiveAt(1) || !a.ActiveAt(5) || a.ActiveAt(0) {
		t.Errorf("A range: %+v", a)
	}
	if !r.ActiveAt(1) || r.ActiveAt(2) || r.ActiveAt(0) {
		t.Errorf("R range: %+v", r)
	}
	if c.ActiveAt(1) || !c.ActiveAt(2) {
		t.Errorf("C range: %+v", c)
	}

	for name, tc := range map[string]struct {
		audit   []PrivateEvent
		slots   []CompartmentSlot
		retired []CompartmentSlot
	}{
		"slot without an enrolment event":  {audit[:3], []CompartmentSlot{aSlot, cSlot}, []CompartmentSlot{rSlot}},
		"enrolled slot missing from slots": {audit, []CompartmentSlot{aSlot}, []CompartmentSlot{rSlot}},
		"revoked slot still active":        {audit, []CompartmentSlot{aSlot, rSlot, cSlot}, nil},
		"retired generation differs":       {audit, []CompartmentSlot{aSlot, cSlot}, []CompartmentSlot{slotOf(f.r, 2, 3)}},
		"revocation at the enrolment generation": {
			[]PrivateEvent{enrol(aSlot, 2), revoke(1, 2)}, nil, []CompartmentSlot{slotOf(f.a, 1, 2)}},
		"duplicate enrolment":      {[]PrivateEvent{enrol(aSlot, 1), enrol(aSlot, 1)}, []CompartmentSlot{aSlot}, nil},
		"revoking an unknown slot": {[]PrivateEvent{revoke(9, 2)}, nil, nil},
		"fingerprint not bound to the compartment": {
			[]PrivateEvent{enrol(CompartmentSlot{Index: 1, Fingerprint: bytes.Repeat([]byte{7}, 16)}, 1)},
			[]CompartmentSlot{{Index: 1, Fingerprint: bytes.Repeat([]byte{7}, 16), KEMPublic: aSlot.KEMPublic, SigPublic: aSlot.SigPublic, Wrapped: []byte{1}}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := FoldSlotKeys(f.vault, f.comp, tc.audit, tc.slots, tc.retired); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestItemVectors(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	put := f.event(f.a, 1, nil, KindPut, 1, 0)
	tomb := f.event(f.a, 2, put, KindTombstone, 1, 0)
	rekey := f.emptyRekey(f.owner0, 3, tomb, 2, 0)
	cut := f.cutover(f.owner0, 1, 0, tomb)

	// ML-DSA signing here is deterministic, so every byte below is reproducible.
	again := f.event(f.a, 1, nil, KindPut, 1, 0)
	if !bytes.Equal(again.Signature, put.Signature) {
		t.Fatal("deterministic signing produced a different signature")
	}
	for name, got := range map[string]string{
		"put message sha256":         digest(put.Message()),
		"put event hash":             hex.EncodeToString(sliceOf(put.Hash())),
		"tombstone event hash":       hex.EncodeToString(sliceOf(tomb.Hash())),
		"empty rekey event hash":     hex.EncodeToString(sliceOf(rekey.Hash())),
		"cutover signed bytes":       digest(cut.SignedBytes(f.vault, f.comp)),
		"rekey_started payload":      digest(cut.RekeyStartedPayload(f.vault, f.comp)),
		"put signature sha256":       digest(put.Signature),
		"cutover signature sha256":   digest(cut.Signature),
		"tombstone message sha256":   digest(tomb.Message()),
		"empty rekey message sha256": digest(rekey.Message()),
	} {
		want, ok := itemVectors[name]
		if !ok {
			t.Errorf("%q: %s", name, got)
			continue
		}
		if got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sliceOf(h [HashSize]byte) []byte { return h[:] }

// itemVectors pin the bytes of the signed messages and hashes of format.md 15.2 and 15.3 for the
// fixture keys (seeds 1 to 5 repeated), so a change to any encoding fails a test.
var itemVectors = map[string]string{
	"put message sha256":         "8c229c5cfa9b3dffb8689d3ff89d0a7daaa364c1342940d1bfe3950de14c491e",
	"put event hash":             "4d76d02f091e21602726b3152d9ab61965d9735119da33837ba2a700fee9e6b8",
	"put signature sha256":       "758392ba55ee56fcae4675e74a94619ebfa0f1809a568e6361bdf1994881edc0",
	"tombstone message sha256":   "709d8cb03f84987eb927e3829892669853351d0ae739e6b013b2b918deeb877c",
	"tombstone event hash":       "c1be72be9a573a6afd5e78ac5b0dbeb27ec2adabc2e3690b2a225fc760064c60",
	"empty rekey message sha256": "329f15895b4fab28a9c20f931c98fa5f5edbcb088ecc07d4b06cad2ae3d8baf1",
	"empty rekey event hash":     "949bfff96b7ad27a9e3da742e8ad9985883cd90d2698d176de187f0504f80ea2",
	"cutover signed bytes":       "56b281efcac91bc1435e9e5c5e9da9045707e3db0293a4abd86cdfe173744e2d",
	"cutover signature sha256":   "07721b72feda1c41245e9e8f17373cb8aea05b11ffaade50eaac56dd7c63b8ce",
	"rekey_started payload":      "4aecab4f86c8fc352056ff1b433eef77507cfa09c6f18f12463ec6449801c761",
}

// TestItemMessageLayout rebuilds the signed bytes of docs/format.md 15.2 and 15.3 field by field,
// without enc.Enc, so the vectors above cannot simply snapshot a mistake in the field order.
func TestItemMessageLayout(t *testing.T) {
	t.Parallel()
	f := newItemFixture(t)
	put := f.event(f.a, 1, nil, KindPut, 1, 0)
	lp := func(b []byte) []byte {
		return append([]byte{byte(len(b) >> 24), byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
	}
	be64 := func(v uint64) []byte {
		return []byte{byte(v >> 56), byte(v >> 48), byte(v >> 40), byte(v >> 32), byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	}
	be32 := func(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }
	var want []byte
	for _, field := range [][]byte{
		[]byte("foreversafe/v3/item-event"), put.VaultID, put.CompartmentID, put.ItemID, be64(put.Seq), be64(uint64(put.Time)),
		put.Prev, be32(put.PolicyGeneration), be32(put.OwnerEpoch), be64(put.BaseSeq), []byte("put"),
		lp(put.OpIDs[0]), put.BodySHA256, put.SignerFingerprint,
	} {
		want = append(want, lp(field)...)
	}
	if !bytes.Equal(put.Message(), want) {
		t.Fatalf("message layout differs from docs/format.md 15.2:\n got %x\nwant %x", put.Message(), want)
	}
	body := sha256.Sum256(append(slices.Clone(put.Nonce), put.Ciphertext...))
	if !bytes.Equal(put.BodySHA256, body[:]) {
		t.Fatal("body_sha256 is not SHA-256(nonce || ciphertext)")
	}
	event := sha256.Sum256(append(lp(put.Message()), lp(put.Signature)...))
	if put.Hash() != event {
		t.Fatal("event_hash is not SHA-256(enc(message, signature))")
	}

	cut := f.cutover(f.owner0, 1, 0, put)
	entry := append(append(append(lp(put.ItemID), lp(be64(1))...), lp(cut.Entries[0].EventHash)...), lp([]byte{0})...)
	wantCut := []byte{}
	for _, field := range [][]byte{[]byte("foreversafe/v3/cutover"), f.vault[:], f.comp[:], be32(1), be32(0), lp(entry)} {
		wantCut = append(wantCut, lp(field)...)
	}
	if !bytes.Equal(cut.SignedBytes(f.vault, f.comp), wantCut) {
		t.Fatalf("cutover layout differs from docs/format.md 15.3")
	}
}
