package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/appexuk/foreversafe/internal/app"
	"github.com/appexuk/foreversafe/internal/vault"
)

type policy struct {
	Threshold int     `json:"threshold"`
	Total     int     `json:"total"`
	ShareSet  float64 `json:"shareSet"`
}

type contact struct {
	Index       int    `json:"index"`
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
}

type item struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	MIME string `json:"mime"`
}

type recovered struct {
	Vault        string    `json:"vault"`
	OwnerKeyFile string    `json:"ownerKeyFile"`
	Usable       int       `json:"usable"`
	Returned     int       `json:"returned"`
	Items        int       `json:"items"`
	Contacts     []contact `json:"contacts"`
}

type report struct {
	VaultID  string    `json:"vaultId"`
	Policy   policy    `json:"policy"`
	Events   int       `json:"events"`
	Head     string    `json:"head"`
	HeadSeq  float64   `json:"headSeq"`
	Unproven []float64 `json:"unproven"`
}

type result struct {
	Version struct {
		FormatVersion int    `json:"formatVersion"`
		KEM           string `json:"kem"`
		Signature     string `json:"signature"`
	} `json:"version"`
	GoldenVerify   report    `json:"goldenVerify"`
	GoldenContacts []contact `json:"goldenContacts"`
	GoldenPolicy   policy    `json:"goldenPolicy"`
	GoldenItems    []item    `json:"goldenItems"`
	GoldenOffers   []struct {
		VaultID            string `json:"vaultId"`
		Index              int    `json:"index"`
		Policy             policy `json:"policy"`
		RequestFingerprint string `json:"requestFingerprint"`
	} `json:"goldenOffers"`
	GoldenRequestFingerprint string    `json:"goldenRequestFingerprint"`
	GoldenRecovered          recovered `json:"goldenRecovered"`

	WasmItems                 []item    `json:"wasmItems"`
	DocRoundTrip              bool      `json:"docRoundTrip"`
	NoteRoundTrip             bool      `json:"noteRoundTrip"`
	Replace                   int       `json:"replace"`
	Rename                    []item    `json:"rename"`
	RemoveMissing             string    `json:"removeMissing"`
	Remove                    []item    `json:"remove"`
	AddedPolicy               policy    `json:"addedPolicy"`
	Added                     contact   `json:"added"`
	RotatedPolicy             policy    `json:"rotatedPolicy"`
	RotatedContacts           []string  `json:"rotatedContacts"`
	WasmVaultMatchesLastWrite bool      `json:"wasmVaultMatchesLastWrite"`
	WasmVault                 string    `json:"wasmVault"`
	WasmOwnerKeyFile          string    `json:"wasmOwnerKeyFile"`
	WasmVerify                report    `json:"wasmVerify"`
	WasmRecovered             recovered `json:"wasmRecovered"`

	Errors  map[string]string `json:"errors"`
	Timings map[string]int    `json:"timings"`
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestWasmMatchesNative builds the module, drives it under Node, and checks
// both directions: Wasm reads the natively made golden vault exactly as native
// code does, and native code reads everything Wasm made.
func TestWasmMatchesNative(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skip("cannot locate GOROOT:", err)
	}
	wasmExec := filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js")
	if _, err := os.Stat(wasmExec); err != nil {
		t.Skip("wasm_exec.js not found:", err)
	}

	dir := t.TempDir()
	wasm := filepath.Join(dir, "foreversafe.wasm")
	build := exec.Command("go", "build", "-o", wasm, ".")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the Wasm module: %v\n%s", err, out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	testdata := filepath.Join("..", "..", "internal", "vault", "testdata")
	cmd := exec.CommandContext(ctx, node, filepath.Join("testdata", "e2e.mjs"), wasm, wasmExec, testdata)
	stdout, err := cmd.Output()
	if err != nil {
		var stderr []byte
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = ee.Stderr
		}
		t.Fatalf("node run failed: %v\n%s\n%s", err, stdout, stderr)
	}
	var line string
	for _, l := range strings.Split(string(stdout), "\n") {
		if rest, ok := strings.CutPrefix(l, "RESULT:"); ok {
			line = rest
		}
	}
	if line == "" {
		t.Fatalf("no RESULT line in output:\n%s", stdout)
	}
	var r result
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatal(err)
	}
	t.Logf("timings in Node (ms): %v", r.Timings)

	if r.Version.FormatVersion != 1 || r.Version.KEM != "ML-KEM-768" || r.Version.Signature != "ML-DSA-65" {
		t.Errorf("version = %+v", r.Version)
	}

	// Wasm reading the native golden vault equals native reading it.
	golden, err := os.ReadFile(filepath.Join(testdata, "golden.fsv"))
	if err != nil {
		t.Fatal(err)
	}
	native, err := app.VerifyVault(golden)
	if err != nil {
		t.Fatal(err)
	}
	gv := r.GoldenVerify
	if gv.VaultID != native.VaultID || gv.Head != native.Head || gv.Events != native.Events ||
		gv.Policy.Threshold != native.Policy.Threshold || gv.Policy.Total != native.Policy.Total ||
		uint32(gv.Policy.ShareSet) != native.Policy.ShareSet {
		t.Fatalf("golden verification differs:\n wasm   %+v\n native %+v", gv, native)
	}
	read := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join(testdata, n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ns, err := app.Unlock(golden, read("owner.key"), []byte("golden-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	nc := ns.Contacts()
	if len(nc) != len(r.GoldenContacts) {
		t.Fatalf("contacts: wasm %d native %d", len(r.GoldenContacts), len(nc))
	}
	for i := range nc {
		if nc[i].Label != r.GoldenContacts[i].Label || nc[i].Fingerprint != r.GoldenContacts[i].Fingerprint || nc[i].Index != r.GoldenContacts[i].Index {
			t.Errorf("contact %d: wasm %+v native %+v", i, r.GoldenContacts[i], nc[i])
		}
	}
	if len(r.GoldenItems) != len(ns.Items()) || r.GoldenPolicy.Threshold != 3 || r.GoldenPolicy.Total != 5 {
		t.Errorf("golden items/policy: %+v %+v", r.GoldenItems, r.GoldenPolicy)
	}
	for i, o := range r.GoldenOffers {
		if want := []int{2, 4, 5}[i]; o.Index != want || o.Policy.Threshold != 3 || o.Policy.Total != 5 ||
			o.RequestFingerprint != r.GoldenRequestFingerprint || o.VaultID != native.VaultID[:16] {
			t.Errorf("offer %d = %+v (request fingerprint %s)", i, o, r.GoldenRequestFingerprint)
		}
	}

	// Native reading what Wasm recovered from the golden vault.
	gr := r.GoldenRecovered
	if gr.Usable != 3 || gr.Returned != 3 || len(gr.Contacts) != 5 {
		t.Errorf("golden recovery in Wasm: %+v", gr)
	}
	back, err := app.Unlock(b64(t, gr.Vault), b64(t, gr.OwnerKeyFile), []byte("the new owner passphrase"))
	if err != nil {
		t.Fatalf("native cannot open the vault Wasm recovered: %v", err)
	}
	if compartments := back.Compartments(); len(compartments) != 1 || compartments[0].Name != "personal" {
		t.Fatalf("recovered golden migration: %+v", compartments)
	}
	back.Close()
	if rep, err := app.VerifyVault(b64(t, gr.Vault)); err != nil || len(rep.Unproven) != 1 || rep.Events != 4 {
		t.Errorf("recovered golden verification: %v %+v", err, rep)
	}

	// Native reading a vault Wasm created and changed.
	if !r.DocRoundTrip || !r.NoteRoundTrip || !r.WasmVaultMatchesLastWrite || r.Replace != 3 {
		t.Errorf("Wasm round trips: doc=%v note=%v lastWrite=%v items=%d", r.DocRoundTrip, r.NoteRoundTrip, r.WasmVaultMatchesLastWrite, r.Replace)
	}
	if r.AddedPolicy.Threshold != 3 || r.AddedPolicy.Total != 6 || r.AddedPolicy.ShareSet != 2 || r.Added.Index != 6 || r.Added.Label != "Person 6" {
		t.Errorf("add contact: %+v %+v", r.AddedPolicy, r.Added)
	}
	if r.RotatedPolicy.Threshold != 3 || r.RotatedPolicy.Total != 5 || r.RotatedPolicy.ShareSet != 3 ||
		len(r.RotatedContacts) != 5 || slices.Contains(r.RotatedContacts, "Person 6") {
		t.Errorf("rotation: %+v %+v", r.RotatedPolicy, r.RotatedContacts)
	}
	if r.RemoveMissing != "item_not_found" || len(r.Rename) != 3 || len(r.Remove) != 2 {
		t.Errorf("rename/remove: missing=%s rename=%+v remove=%+v", r.RemoveMissing, r.Rename, r.Remove)
	}
	wasmVault := b64(t, r.WasmVault)
	nrep, err := app.VerifyVault(wasmVault)
	if err != nil {
		t.Fatal(err)
	}
	if r.WasmVerify.Head != nrep.Head || r.WasmVerify.Events != nrep.Events || nrep.Events != 10 {
		t.Errorf("verification of the Wasm vault: wasm %+v native %+v", r.WasmVerify, nrep)
	}
	ws, err := app.Unlock(wasmVault, b64(t, r.WasmOwnerKeyFile), []byte("a long enough passphrase"))
	if err != nil {
		t.Fatalf("native cannot unlock the vault Wasm created: %v", err)
	}
	defer ws.Close()
	if d, err := ws.Get("github_pat"); !errors.Is(err, vault.ErrItemNotFound) || d != nil {
		t.Errorf("old/replaced item should no longer exist after rename and remove: %v %v", d, err)
	}
	if d, err := ws.Get("github-renamed"); !errors.Is(err, vault.ErrItemNotFound) || d != nil {
		t.Errorf("removed item = %v %v", d, err)
	}
	if d, err := ws.Get("wifi"); err != nil || string(d.Data) != "line one\nline two ✓" || d.Kind != vault.KindNote {
		t.Errorf("note = %v %v", d, err)
	}
	doc, err := ws.Get("contract.pdf")
	if err != nil || len(doc.Data) != 5300 || doc.MIME != "application/pdf" {
		t.Fatalf("document = %v %v", doc, err)
	}
	for i, b := range doc.Data {
		if b != byte(i%256) {
			t.Fatalf("document byte %d = %d", i, b)
		}
	}
	wr := r.WasmRecovered
	if wr.Usable != 3 || wr.Items != 2 {
		t.Errorf("Wasm recovery: %+v", wr)
	}
	rs, err := app.Unlock(b64(t, wr.Vault), b64(t, wr.OwnerKeyFile), []byte("another new passphrase"))
	if err != nil {
		t.Fatalf("native cannot open the vault Wasm recovered from its own vault: %v", err)
	}
	rs.Close()

	// Errors are stable codes, never exceptions.
	want := map[string]string{
		"wrongPassphrase": "wrong_passphrase", "tamperedVault": "verification_failed", "notAVault": "bad_file",
		"duplicateItem": "item_exists", "missingItem": "item_not_found", "binaryPassword": "invalid_item",
		"missingOption": "invalid_input", "wrongType": "invalid_input", "shortPassphrase": "invalid_input",
		"noShares": "insufficient_shares", "sharesNotArray": "invalid_input", "notAContact": "not_a_contact",
		"requestForOtherVault": "request_mismatch", "lockedSession": "invalid_input", "unknownOffer": "invalid_input",
		"noArguments": "invalid_input",
	}
	for name, code := range want {
		if got := r.Errors[name]; got != code {
			t.Errorf("error %s: code %q, want %q", name, got, code)
		}
	}
	for name := range r.Errors {
		if _, ok := want[name]; !ok {
			t.Errorf("untested error case %s", name)
		}
	}
}
