package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

type fixture struct {
	id     crypto.VaultID
	secret []byte
	owner  *crypto.OwnerKeys
	chain  []Event
	opts   VerifyOptions
}

// must unwraps a value-and-error result; a failure panics, which fails the test.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func contentHash(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func ownerPub(k *crypto.OwnerKeys) []byte { return k.Sig.PublicKey().Bytes() }

// newFixture builds: created(3-of-5), content_updated, content_updated, reconfigured(set 2).
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		id:     must(crypto.NewVaultID()),
		secret: must(crypto.NewSecret()),
		owner:  must(crypto.GenerateOwnerKeys()),
	}
	steps := []struct {
		typ     string
		payload []byte
	}{
		{EventVaultCreated, CreatedPayload(3, 5, 1, ownerPub(f.owner))},
		{EventContentUpdated, nil},
		{EventContentUpdated, nil},
		{EventRecoveryReconfigured, ReconfiguredPayload(3, 6, 2)},
	}
	for i, s := range steps {
		f.chain = must(Append(f.chain, f.id, s.typ, int64(1000+i), contentHash(string(rune('a'+i))), s.payload, f.owner.Sig))
	}
	f.opts = VerifyOptions{OwnerSigPublic: ownerPub(f.owner), ContentSHA256: contentHash("d")}
	return f
}

func clone(chain []Event) []Event {
	out := slices.Clone(chain)
	for i := range out {
		out[i].Prev = bytes.Clone(out[i].Prev)
		out[i].ContentSHA256 = bytes.Clone(out[i].ContentSHA256)
		out[i].Payload = bytes.Clone(out[i].Payload)
		out[i].Signature = bytes.Clone(out[i].Signature)
	}
	return out
}

func TestVerifyValidChain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rep, err := Verify(f.id, f.chain, f.opts)
	if err != nil {
		t.Fatal(err)
	}
	head := must(ChainHead(f.id, f.chain))
	if rep.Length != 4 || rep.Head != head || rep.Head.Seq != 3 {
		t.Fatalf("report = %+v", rep)
	}
	if rep.Threshold != 3 || rep.Total != 6 || rep.ShareSet != 2 {
		t.Fatalf("policy = %d-of-%d set %d", rep.Threshold, rep.Total, rep.ShareSet)
	}
	shared, err := recordchain.Verify(f.id, f.chain, recordchain.VerifyOptions{
		OwnerSigPublic: f.opts.OwnerSigPublic, ContentSHA256: f.opts.ContentSHA256,
	})
	if err != nil || shared.Head != rep.Head || shared.Threshold != rep.Threshold || shared.Total != rep.Total || shared.ShareSet != rep.ShareSet {
		t.Fatalf("shared verifier = %+v, %v", shared, err)
	}
	if len(rep.Unproven) != 0 || rep.ProofsChecked {
		t.Fatalf("unexpected proof state: %+v", rep)
	}
	if _, err := Verify(f.id, nil, f.opts); !errors.Is(err, ErrEmptyChain) {
		t.Fatalf("empty chain: %v", err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	foreign := must(crypto.GenerateOwnerKeys())
	otherID := must(crypto.NewVaultID())

	tests := []struct {
		name   string
		mutate func(c []Event) []Event
		opts   func(o VerifyOptions) VerifyOptions
		want   error
	}{
		{"edit time", func(c []Event) []Event { c[1].Time++; return c }, nil, ErrBadSignature},
		{"edit content hash", func(c []Event) []Event { c[2].ContentSHA256[0] ^= 1; return c }, nil, ErrBadSignature},
		{"edit payload", func(c []Event) []Event { c[0].Payload[len(c[0].Payload)-1] ^= 1; return c }, nil, ErrBadSignature},
		{"edit signature", func(c []Event) []Event { c[1].Signature[0] ^= 1; return c }, nil, ErrBadSignature},
		{"edit prev", func(c []Event) []Event { c[2].Prev[0] ^= 1; return c }, nil, ErrBrokenLink},
		{"delete middle", func(c []Event) []Event { return slices.Delete(c, 1, 2) }, nil, ErrBadSequence},
		{"delete first", func(c []Event) []Event { return c[1:] }, nil, ErrBadSequence},
		{"reorder", func(c []Event) []Event { c[1], c[2] = c[2], c[1]; return c }, nil, ErrBadSequence},
		{"delete and renumber", func(c []Event) []Event {
			c = slices.Delete(c, 1, 2)
			for i := range c {
				c[i].Seq = uint64(i)
			}
			return c
		}, nil, ErrBrokenLink},
		{"truncate tail", func(c []Event) []Event { return c[:3] }, nil, ErrContentMismatch},
		{"signed by foreign key", func(c []Event) []Event {
			c = must(Append(c, f.id, EventContentUpdated, 2000, contentHash("e"), nil, foreign.Sig))
			return c
		}, func(o VerifyOptions) VerifyOptions { o.ContentSHA256 = contentHash("e"); return o }, ErrBadSignature},
		{"valid chain, wrong owner", func(c []Event) []Event { return c },
			func(o VerifyOptions) VerifyOptions { o.OwnerSigPublic = ownerPub(foreign); return o }, ErrUnexpectedOwner},
		{"content swapped", func(c []Event) []Event { return c },
			func(o VerifyOptions) VerifyOptions { o.ContentSHA256 = contentHash("other"); return o }, ErrContentMismatch},
		{"events from another vault", func(c []Event) []Event { return c }, nil, ErrBadSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts, id := f.opts, f.id
			if tt.opts != nil {
				opts = tt.opts(opts)
			}
			if tt.name == "events from another vault" {
				id = otherID
			}
			_, err := Verify(id, tt.mutate(clone(f.chain)), opts)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifyRejectsAttackerRebuiltChain(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	attacker := must(crypto.GenerateOwnerKeys())
	var forged []Event
	forged = must(Append(forged, f.id, EventVaultCreated, 1, contentHash("x"), CreatedPayload(3, 5, 1, ownerPub(attacker)), attacker.Sig))
	forged = must(Append(forged, f.id, EventContentUpdated, 2, contentHash("d"), nil, attacker.Sig))

	opts := VerifyOptions{OwnerSigPublic: ownerPub(attacker), ContentSHA256: contentHash("d")}
	if _, err := Verify(f.id, forged, opts); err != nil {
		t.Fatalf("a self-consistent chain verifies on its own: %v", err)
	}
	// Against the genuine vault's owner key it must be rejected.
	opts.OwnerSigPublic = ownerPub(f.owner)
	if _, err := Verify(f.id, forged, opts); !errors.Is(err, ErrUnexpectedOwner) {
		t.Fatalf("got %v, want ErrUnexpectedOwner", err)
	}
}

func TestVerifyStructuralRules(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	sig := ownerPub(f.owner)
	build := func(steps ...struct {
		typ     string
		payload []byte
	}) []Event {
		var c []Event
		for i, s := range steps {
			c = must(Append(c, f.id, s.typ, int64(i), contentHash("z"), s.payload, f.owner.Sig))
		}
		return c
	}
	type step = struct {
		typ     string
		payload []byte
	}
	created := step{EventVaultCreated, CreatedPayload(2, 3, 1, sig)}
	opts := VerifyOptions{OwnerSigPublic: sig, ContentSHA256: contentHash("z")}

	tests := []struct {
		name  string
		chain []Event
		want  error
	}{
		{"first event not created", build(step{EventContentUpdated, nil}), ErrBadEvent},
		{"created twice", build(created, created), ErrBadEvent},
		{"unknown type", build(created, step{"mystery", nil}), ErrBadEvent},
		{"share set skips", build(created, step{EventRecoveryReconfigured, ReconfiguredPayload(2, 3, 3)}), ErrBadPayload},
		{"share set repeats", build(created, step{EventRecoveryReconfigured, ReconfiguredPayload(2, 3, 1)}), ErrBadPayload},
		{"created with set 2", build(step{EventVaultCreated, CreatedPayload(2, 3, 2, sig)}), ErrBadPayload},
		{"threshold above total", build(step{EventVaultCreated, CreatedPayload(4, 3, 1, sig)}), ErrBadPayload},
		{"too many shares", build(step{EventVaultCreated, CreatedPayload(2, 17, 1, sig)}), ErrBadPayload},
		{"bad signing key", build(step{EventVaultCreated, CreatedPayload(2, 3, 1, sig[:10])}), ErrBadPayload},
		{"payload on content_updated", build(created, step{EventContentUpdated, []byte{1}}), ErrBadPayload},
		{"garbage payload", build(step{EventVaultCreated, []byte{0, 0, 0, 9}}), ErrBadPayload},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := Verify(f.id, tt.chain, opts); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}

	if _, err := Append(nil, f.id, EventVaultCreated, 0, contentHash("z"), make([]byte, maxPayload+1), f.owner.Sig); !errors.Is(err, ErrBadEvent) {
		t.Errorf("oversize payload: %v", err)
	}
}

func TestOwnerReplacement(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	newOwner := must(crypto.GenerateOwnerKeys())
	chain := must(ReplaceOwner(f.chain, f.id, 3000, contentHash("e"), f.secret, newOwner))
	opts := VerifyOptions{OwnerSigPublic: ownerPub(newOwner), ContentSHA256: contentHash("e")}

	rep, err := Verify(f.id, chain, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rep.Unproven, []uint64{4}) || rep.ProofsChecked {
		t.Fatalf("public level must flag the replacement as unproven: %+v", rep)
	}
	sharedOpts := recordchain.VerifyOptions{OwnerSigPublic: opts.OwnerSigPublic, ContentSHA256: opts.ContentSHA256}
	shared, err := recordchain.Verify(f.id, chain, sharedOpts)
	if err != nil || !slices.Equal(shared.Unproven, []uint64{4}) || shared.ProofsChecked {
		t.Fatalf("shared public verification = %+v, %v", shared, err)
	}

	withSecret := opts
	withSecret.Secret = f.secret
	rep, err = Verify(f.id, chain, withSecret)
	if err != nil || !rep.ProofsChecked || len(rep.Unproven) != 0 {
		t.Fatalf("secret-holder verification: %v %+v", err, rep)
	}
	sharedOpts.VerifyOwnerProof = func(id crypto.VaultID, prev, newSigPublic, proof []byte) bool {
		return crypto.VerifyOwnerReplacedProof(f.secret, id, prev, newSigPublic, proof)
	}
	shared, err = recordchain.Verify(f.id, chain, sharedOpts)
	if err != nil || !shared.ProofsChecked || len(shared.Unproven) != 0 {
		t.Fatalf("shared secret-holder verification: %v %+v", err, shared)
	}

	wrong := opts
	wrong.Secret = must(crypto.NewSecret())
	if _, err := Verify(f.id, chain, wrong); !errors.Is(err, ErrBadProof) {
		t.Fatalf("wrong secret: %v", err)
	}
	sharedOpts.VerifyOwnerProof = func(id crypto.VaultID, prev, newSigPublic, proof []byte) bool {
		return crypto.VerifyOwnerReplacedProof(wrong.Secret, id, prev, newSigPublic, proof)
	}
	if _, err := recordchain.Verify(f.id, chain, sharedOpts); !errors.Is(err, recordchain.ErrBadProof) {
		t.Fatalf("shared verifier wrong secret: %v", err)
	}
	sharedOpts.VerifyOwnerProof = func(id crypto.VaultID, prev, newSigPublic, proof []byte) bool {
		return crypto.VerifyOwnerReplacedProof(nil, id, prev, newSigPublic, proof)
	}
	if _, err := recordchain.Verify(f.id, chain, sharedOpts); !errors.Is(err, recordchain.ErrBadProof) {
		t.Fatalf("shared verifier invalid secret: %v", err)
	}

	// An attacker who only has the file can append a replacement with a bogus
	// proof: public verification passes but flags it, secret-holder fails.
	attacker := must(crypto.GenerateOwnerKeys())
	bogus := OwnerReplacedPayload(ownerPub(attacker), attacker.KEM.PublicKey().Bytes(), make([]byte, 32))
	forged := must(Append(f.chain, f.id, EventOwnerReplaced, 3000, contentHash("e"), bogus, attacker.Sig))
	fopts := VerifyOptions{OwnerSigPublic: ownerPub(attacker), ContentSHA256: contentHash("e")}
	rep, err = Verify(f.id, forged, fopts)
	if err != nil || len(rep.Unproven) != 1 {
		t.Fatalf("public level on forged replacement: %v %+v", err, rep)
	}
	fopts.Secret = f.secret
	if _, err := Verify(f.id, forged, fopts); !errors.Is(err, ErrBadProof) {
		t.Fatalf("forged replacement with secret: %v", err)
	}
	sharedOpts.OwnerSigPublic = ownerPub(attacker)
	sharedOpts.VerifyOwnerProof = func(id crypto.VaultID, prev, newSigPublic, proof []byte) bool {
		return crypto.VerifyOwnerReplacedProof(f.secret, id, prev, newSigPublic, proof)
	}
	if _, err := recordchain.Verify(f.id, forged, sharedOpts); !errors.Is(err, recordchain.ErrBadProof) {
		t.Fatalf("shared verifier invalid proof: %v", err)
	}

	// After a replacement the old key can no longer sign.
	stale := must(Append(chain, f.id, EventContentUpdated, 4000, contentHash("f"), nil, f.owner.Sig))
	if _, err := Verify(f.id, stale, VerifyOptions{OwnerSigPublic: ownerPub(newOwner), ContentSHA256: contentHash("f")}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("old key after replacement: %v", err)
	}

	// Malformed payload fields.
	bad := must(Append(f.chain, f.id, EventOwnerReplaced, 3000, contentHash("e"),
		OwnerReplacedPayload(ownerPub(newOwner), []byte{1}, make([]byte, 32)), newOwner.Sig))
	if _, err := Verify(f.id, bad, opts); !errors.Is(err, ErrBadPayload) {
		t.Fatalf("short KEM key: %v", err)
	}
}

func TestExtendsDetectsRollbackAndFork(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	seen := must(ChainHead(f.id, f.chain))

	rep := must(Verify(f.id, f.chain, f.opts))
	if err := rep.Extends(seen); err != nil {
		t.Fatalf("same chain: %v", err)
	}

	longer := must(Append(f.chain, f.id, EventContentUpdated, 5000, contentHash("e"), nil, f.owner.Sig))
	rep = must(Verify(f.id, longer, VerifyOptions{OwnerSigPublic: f.opts.OwnerSigPublic, ContentSHA256: contentHash("e")}))
	if err := rep.Extends(seen); err != nil {
		t.Fatalf("extended chain: %v", err)
	}

	// An older but internally valid copy of the vault.
	older := must(Verify(f.id, f.chain[:3], VerifyOptions{OwnerSigPublic: f.opts.OwnerSigPublic, ContentSHA256: contentHash("c")}))
	if err := older.Extends(seen); !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback: %v", err)
	}

	// Same length, different history from event 3 onwards.
	fork := must(Append(f.chain[:3], f.id, EventContentUpdated, 9999, contentHash("d"), nil, f.owner.Sig))
	rep = must(Verify(f.id, fork, f.opts))
	if err := rep.Extends(seen); !errors.Is(err, ErrFork) {
		t.Fatalf("fork: %v", err)
	}
}

func TestRootChainCompaction(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	compacted, err := recordchain.CompactRootCheckpoint(f.id, f.chain, 5000, contentHash("d"), f.owner.Sig)
	if err != nil {
		t.Fatal(err)
	}
	if len(compacted) != 1 || compacted[0].Type != recordchain.EventPrivateCheckpoint {
		t.Fatalf("compacted chain = %+v", compacted)
	}
	report, err := recordchain.Verify(f.id, compacted, recordchain.VerifyOptions{
		OwnerSigPublic: ownerPub(f.owner),
		ContentSHA256:  contentHash("d"),
	})
	if err != nil {
		t.Fatalf("compacted root verification: %v", err)
	}
	if report.Head.Seq != compacted[0].Seq {
		t.Fatalf("compacted head = %+v", report.Head)
	}
}

func TestAppendDoesNotMutateInput(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	before := len(f.chain)
	a := must(Append(f.chain, f.id, EventContentUpdated, 1, contentHash("p"), nil, f.owner.Sig))
	b := must(Append(f.chain, f.id, EventContentUpdated, 2, contentHash("q"), nil, f.owner.Sig))
	if len(f.chain) != before || a[before].Time == b[before].Time {
		t.Fatal("Append must not share backing storage with its input")
	}
}

func TestTimeProofIsReservedAndNotSigned(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	hashBefore := f.chain[1].Hash(f.id)

	stamped := clone(f.chain)
	stamped[1].TimeProof = &TimeProof{Service: "opentimestamps", Proof: []byte{1, 2, 3}}
	if stamped[1].Hash(f.id) != hashBefore {
		t.Fatal("time proof must not change the event hash")
	}
	if _, err := Verify(f.id, stamped, f.opts); err != nil {
		t.Fatalf("time-proofed chain: %v", err)
	}

	data, err := json.Marshal(stamped)
	if err != nil {
		t.Fatal(err)
	}
	var back []Event
	if err := strictjson.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back[1].TimeProof == nil || back[1].TimeProof.Service != "opentimestamps" || back[0].TimeProof != nil {
		t.Fatal("time proof did not round trip")
	}
	if _, err := Verify(f.id, back, f.opts); err != nil {
		t.Fatalf("after JSON round trip: %v", err)
	}
	if bytes.Contains(must(json.Marshal(f.chain[:1])), []byte("time_proof")) {
		t.Fatal("time proof must be omitted when empty")
	}
	if err := strictjson.Unmarshal([]byte(`[{"seq":0,"extra":1}]`), &back); err == nil {
		t.Fatal("unknown event field accepted")
	}
}
