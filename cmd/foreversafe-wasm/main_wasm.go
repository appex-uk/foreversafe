//go:build js && wasm

// Command foreversafe-wasm is the browser client's Wasm module. It exposes the
// vault operations as globalThis.foreversafe. All cryptography runs inside the
// module; secrets never leave it except as the files the user asked for.
//
// Every function takes one options object and returns an object with ok:true
// and results, or ok:false with a stable error code and a message. Binary
// values are Uint8Array; passphrases may be a string or a Uint8Array. Calls
// run to completion on the calling thread (a 64 MiB Argon2id takes a few
// hundred milliseconds), so a page should load the module in a Web Worker.
package main

import (
	"fmt"
	"sync"
	"syscall/js"
	"time"

	"github.com/appexuk/foreversafe/internal/app"
	"github.com/appexuk/foreversafe/internal/vault"
)

var (
	mu             sync.Mutex
	nextID         uint64 = 1
	sessions              = map[uint64]*app.Session{}
	scopedSessions        = map[uint64]*app.ScopedSession{}
	offers                = map[uint64]*app.ShareOffer{}
)

func main() {
	api := js.Global().Get("Object").New()
	reg := func(name string, h handler) { api.Set(name, js.FuncOf(wrap(h))) }

	reg("version", version)
	reg("generateContactKey", generateContactKey)
	reg("generateCompartmentKey", generateCompartmentKey)
	reg("exportEnrolmentRequest", exportEnrolmentRequest)
	reg("parseEnrolmentRequest", parseEnrolmentRequest)
	reg("fingerprint", fingerprint)
	reg("createVault", createVault)
	reg("unlock", unlock)
	reg("lock", lock)
	reg("sealPending", sealPending)
	reg("openPending", openPending)
	reg("listItems", listItems)
	reg("getItem", getItem)
	reg("putItem", putItem)
	reg("removeItem", removeItem)
	reg("renameItem", renameItem)
	reg("createCompartment", createCompartment)
	reg("addPrivateRecipient", addPrivateRecipient)
	reg("listPrivateRecipients", listPrivateRecipients)
	reg("exportAccessBundle", exportAccessBundle)
	reg("parseAccessBundle", parseAccessBundle)
	reg("requireOwnerCheckCode", requireOwnerCheckCode)
	reg("revokePrivateRecipient", revokePrivateRecipient)
	reg("unlockScoped", unlockScoped)
	reg("lockScoped", lockScoped)
	reg("listScopedItems", listScopedItems)
	reg("getScopedItem", getScopedItem)
	reg("putScopedItem", putScopedItem)
	reg("removeScopedItem", removeScopedItem)
	reg("renameCompartment", renameCompartment)
	reg("moveItem", moveItem)
	reg("rotateVault", rotateVault)
	reg("fullOwnerCompromiseRotation", fullOwnerCompromiseRotation)
	reg("listContacts", listContacts)
	reg("addContact", addContact)
	reg("configureRecovery", configureRecovery)
	reg("removeRecovery", removeRecovery)
	reg("vaultBytes", vaultBytes)
	reg("listAuditHistory", listAuditHistory)
	reg("verifyVault", verifyVault)
	reg("recoveryRequest", recoveryRequest)
	reg("openShare", openShare)
	reg("releaseShare", releaseShare)
	reg("closeShare", closeShare)
	reg("recover", recoverVault)

	api.Set("ready", true)
	js.Global().Set("foreversafe", api)
	if cb := js.Global().Get("onForeverSafeReady"); cb.Type() == js.TypeFunction {
		cb.Invoke()
	}
	select {} // keep the module alive for calls from JS
}

// ---- plumbing ----

type handler func(o opts) (map[string]any, error)

func wrap(h handler) func(js.Value, []js.Value) any {
	return func(_ js.Value, args []js.Value) (ret any) {
		defer func() {
			if r := recover(); r != nil {
				ret = failure("internal", fmt.Sprint("unexpected error: ", r), nil)
			}
		}()
		o := opts{js.Global().Get("Object").New()}
		if len(args) > 0 && args[0].Type() == js.TypeObject {
			o = opts{args[0]}
		}
		res, err := h(o)
		if err != nil {
			return failure(app.ErrorCode(err), err.Error(), res)
		}
		if res == nil {
			res = map[string]any{}
		}
		res["ok"] = true
		return res
	}
}

func failure(code, msg string, extra map[string]any) map[string]any {
	out := map[string]any{"ok": false, "code": code, "error": msg}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func u8(b []byte) js.Value {
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	return a
}

type opts struct{ v js.Value }

func missing(name string) error { return fmt.Errorf("%w: %q is required", app.ErrInvalidInput, name) }

// bytes reads a string or Uint8Array option.
func (o opts) bytes(name string) ([]byte, error) { return bytesOf(o.v.Get(name), name) }

func bytesOf(v js.Value, name string) ([]byte, error) {
	switch {
	case v.IsUndefined() || v.IsNull():
		return nil, missing(name)
	case v.Type() == js.TypeString:
		return []byte(v.String()), nil
	case v.InstanceOf(js.Global().Get("Uint8Array")):
		b := make([]byte, v.Get("length").Int())
		js.CopyBytesToGo(b, v)
		return b, nil
	}
	return nil, fmt.Errorf("%w: %q must be a string or Uint8Array", app.ErrInvalidInput, name)
}

func (o opts) str(name string) (string, error) {
	v := o.v.Get(name)
	if v.Type() != js.TypeString {
		return "", fmt.Errorf("%w: %q must be a string", app.ErrInvalidInput, name)
	}
	return v.String(), nil
}

func (o opts) optString(name string) string {
	if v := o.v.Get(name); v.Type() == js.TypeString {
		return v.String()
	}
	return ""
}

func (o opts) integer(name string) (int, error) {
	v := o.v.Get(name)
	if v.Type() != js.TypeNumber {
		return 0, fmt.Errorf("%w: %q must be a number", app.ErrInvalidInput, name)
	}
	return v.Int(), nil
}

func (o opts) optInt(name string) int {
	if v := o.v.Get(name); v.Type() == js.TypeNumber {
		return v.Int()
	}
	return 0
}

func (o opts) flag(name string) bool {
	v := o.v.Get(name)
	return v.Type() == js.TypeBoolean && v.Bool()
}

// now is the caller-supplied time in Unix seconds, or the clock.
func (o opts) now() int64 {
	if v := o.v.Get("now"); v.Type() == js.TypeNumber {
		return int64(v.Float())
	}
	return time.Now().Unix()
}

func (o opts) list(name string) ([]js.Value, error) {
	v := o.v.Get(name)
	if v.IsUndefined() || v.IsNull() || !js.Global().Get("Array").Call("isArray", v).Bool() {
		return nil, fmt.Errorf("%w: %q must be an array", app.ErrInvalidInput, name)
	}
	out := make([]js.Value, v.Length())
	for i := range out {
		out[i] = v.Index(i)
	}
	return out, nil
}

func register[T any](m map[uint64]T, v T) uint64 {
	mu.Lock()
	defer mu.Unlock()
	id := nextID
	nextID++
	m[id] = v
	return id
}

func lookup[T any](m map[uint64]T, o opts, name string) (T, uint64, error) {
	var zero T
	id, err := o.integer(name)
	if err != nil {
		return zero, 0, err
	}
	mu.Lock()
	defer mu.Unlock()
	v, ok := m[uint64(id)]
	if !ok {
		return zero, 0, fmt.Errorf("%w: unknown or closed %s handle", app.ErrInvalidInput, name)
	}
	return v, uint64(id), nil
}

func drop[T any](m map[uint64]T, id uint64) (T, bool) {
	mu.Lock()
	defer mu.Unlock()
	v, ok := m[id]
	delete(m, id)
	return v, ok
}

// ---- views ----

func policyView(p app.Policy) map[string]any {
	return map[string]any{"threshold": p.Threshold, "total": p.Total, "shareSet": float64(p.ShareSet)}
}

func contactsView(c []app.ContactInfo) []any {
	out := make([]any, len(c))
	for i, x := range c {
		out[i] = map[string]any{"index": x.Index, "label": x.Label, "fingerprint": x.Fingerprint}
	}
	return out
}

func itemsView(s *app.Session) []any {
	items := s.Items()
	out := make([]any, len(items))
	for i, it := range items {
		out[i] = map[string]any{"id": it.ID, "compartmentId": it.CompartmentID, "name": it.Name, "kind": it.Kind, "mime": it.MIME, "modified": float64(it.Modified)}
	}
	return out
}

func sessionView(id uint64, s *app.Session) map[string]any {
	compartments := s.Compartments()
	views := make([]any, len(compartments))
	for i, c := range compartments {
		views[i] = map[string]any{"id": c.ID, "name": c.Name, "description": c.Description, "created": float64(c.Created), "private": c.Private}
	}
	return map[string]any{
		"session": float64(id), "policy": policyView(s.Policy()),
		"contacts": contactsView(s.Contacts()), "items": itemsView(s), "compartments": views,
		"itemLayout": s.IsItemLayout(),
	}
}

// ---- operations ----

func version(opts) (map[string]any, error) {
	return map[string]any{
		"formatVersion": vault.Version, "kem": "ML-KEM-768", "signature": "ML-DSA-65",
		"aead": "XChaCha20-Poly1305", "kdf": "Argon2id", "minPassphrase": app.MinPassphrase,
	}, nil
}

func generateContactKey(o opts) (map[string]any, error) {
	pass, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	k, err := app.GenerateContactKey(pass)
	if err != nil {
		return nil, err
	}
	return map[string]any{"keyFile": u8(k.KeyFile), "publicKey": k.PublicKey, "fingerprint": k.Fingerprint}, nil
}

func generateCompartmentKey(o opts) (map[string]any, error) {
	pass, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	k, err := app.GenerateCompartmentKey(pass)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"keyFile": u8(k.KeyFile), "kemPublic": k.KEMPublic,
		"sigPublic": k.SigPublic, "fingerprint": k.Fingerprint,
	}, nil
}

func exportEnrolmentRequest(o opts) (map[string]any, error) {
	keyFile, err := o.bytes("keyFile")
	if err != nil {
		return nil, err
	}
	passphrase, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(passphrase)
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	data, err := app.ExportEnrolmentRequest(keyFile, passphrase, name, o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"request": u8(data)}, nil
}

func parseEnrolmentRequest(o opts) (map[string]any, error) {
	data, err := o.bytes("request")
	if err != nil {
		return nil, err
	}
	request, err := app.ParseEnrolmentRequest(data)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"proposedName": request.ProposedName,
		"fingerprint":  request.Fingerprint,
		"checkCode":    request.CheckCode,
		"kemPublic":    request.KEMPublic,
		"sigPublic":    request.SigPublic,
		"created":      request.Created,
	}, nil
}

func fingerprint(o opts) (map[string]any, error) {
	key, err := o.str("publicKey")
	if err != nil {
		return nil, err
	}
	fp, err := app.PublicKeyFingerprint(key)
	if err != nil {
		return nil, err
	}
	return map[string]any{"fingerprint": fp}, nil
}

func createVault(o opts) (map[string]any, error) {
	threshold, err := o.integer("threshold")
	if err != nil {
		return nil, err
	}
	if !o.flag("riskAcknowledged") {
		return nil, fmt.Errorf("%w: owner risk acknowledgement is required", app.ErrInvalidInput)
	}
	riskTextVersion, err := o.integer("riskTextVersion")
	if err != nil {
		return nil, err
	}
	pass, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	list, err := o.list("contacts")
	if err != nil {
		return nil, err
	}
	var contacts []app.NewContact
	for _, c := range list {
		contacts = append(contacts, app.NewContact{Label: opts{c}.optString("label"), PublicKey: opts{c}.optString("publicKey")})
	}
	res, err := app.CreateVault(app.CreateParams{
		Threshold:              threshold,
		Contacts:               contacts,
		Passphrase:             pass,
		Now:                    o.now(),
		RiskAcknowledged:       true,
		RiskTextVersion:        uint32(riskTextVersion),
		RiskRecoveryConfigured: threshold > 0,
	})
	if err != nil {
		return nil, err
	}
	id := register(sessions, res.Session)
	out := sessionView(id, res.Session)
	out["vault"], out["ownerKeyFile"] = u8(res.Vault), u8(res.OwnerKeyFile)
	return out, nil
}

func unlock(o opts) (map[string]any, error) {
	data, err := o.bytes("vault")
	if err != nil {
		return nil, err
	}
	keyFile, err := o.bytes("keyFile")
	if err != nil {
		return nil, err
	}
	pass, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	s, err := app.Unlock(data, keyFile, pass)
	if err != nil {
		return nil, err
	}
	upgraded, migrated, err := s.MigrateCompartments(o.now())
	if err != nil {
		s.Close()
		return nil, err
	}
	out := sessionView(register(sessions, s), s)
	out["migrated"] = migrated
	if migrated {
		out["vault"] = u8(upgraded)
	}
	return out, nil
}

func lock(o opts) (map[string]any, error) {
	_, id, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	if s, ok := drop(sessions, id); ok {
		s.Close()
	}
	return nil, nil
}

func sealPending(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	vaultID, err := o.str("vaultId")
	if err != nil {
		return nil, err
	}
	compartmentID, err := o.str("compartmentId")
	if err != nil {
		return nil, err
	}
	plaintext, err := o.bytes("plaintext")
	if err != nil {
		return nil, err
	}
	snapshot, err := s.SealPending(vaultID, compartmentID, plaintext)
	if err != nil {
		return nil, err
	}
	return map[string]any{"snapshot": u8(snapshot)}, nil
}

func openPending(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	vaultID, err := o.str("vaultId")
	if err != nil {
		return nil, err
	}
	compartmentID, err := o.str("compartmentId")
	if err != nil {
		return nil, err
	}
	snapshot, err := o.bytes("snapshot")
	if err != nil {
		return nil, err
	}
	plaintext, err := s.OpenPending(vaultID, compartmentID, snapshot)
	if err != nil {
		return nil, err
	}
	return map[string]any{"plaintext": u8(plaintext)}, nil
}

func listItems(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": itemsView(s)}, nil
}

func getItem(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	var d *app.ItemData
	if id := o.optString("compartmentId"); id != "" {
		d, err = s.GetIn(id, name)
	} else {
		d, err = s.Get(name)
	}
	if err != nil {
		return nil, err
	}
	out := map[string]any{"kind": d.Kind, "mime": d.MIME, "data": u8(d.Data)}
	if d.Kind != vault.KindDocument {
		out["text"] = string(d.Data)
	}
	clear(d.Data)
	return out, nil
}

func putItem(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	value, err := o.bytes("value")
	if err != nil {
		return nil, err
	}
	defer clear(value)
	kind := o.optString("kind")
	if kind == "" {
		kind = vault.KindPassword
	}
	in := vault.ItemInput{Kind: kind, Name: name, Value: value, MIME: o.optString("mime")}
	var data []byte
	if id := o.optString("compartmentId"); id != "" {
		data, err = s.PutIn(id, in, o.flag("replace"), o.now())
	} else {
		data, err = s.Put(in, o.flag("replace"), o.now())
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data), "items": itemsView(s)}, nil
}

func removeItem(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	var data []byte
	if id := o.optString("compartmentId"); id != "" {
		data, err = s.RemoveIn(id, name, o.now())
	} else {
		data, err = s.Remove(name, o.now())
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data), "items": itemsView(s)}, nil
}

func renameItem(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	oldName, err := o.str("oldName")
	if err != nil {
		return nil, err
	}
	newName, err := o.str("newName")
	if err != nil {
		return nil, err
	}
	var data []byte
	if id := o.optString("compartmentId"); id != "" {
		data, err = s.RenameIn(id, oldName, newName, o.now())
	} else {
		data, err = s.Rename(oldName, newName, o.now())
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data), "items": itemsView(s)}, nil
}

func createCompartment(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	var data []byte
	var privateErr error
	if o.flag("private") {
		data, _, privateErr = s.CreatePrivateCompartment(name, o.optString("description"), o.now())
	} else {
		data, _, privateErr = s.CreateCompartment(name, o.optString("description"), o.now())
	}
	if privateErr != nil {
		return nil, privateErr
	}
	out := sessionView(0, s)
	delete(out, "session")
	out["vault"] = u8(data)
	return out, nil
}

func renameCompartment(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	id, err := o.str("compartmentId")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	data, err := s.RenameCompartment(id, name, o.now())
	if err != nil {
		return nil, err
	}
	out := sessionView(0, s)
	delete(out, "session")
	out["vault"] = u8(data)
	return out, nil
}

func listPrivateRecipients(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	id, err := o.str("compartmentId")
	if err != nil {
		return nil, err
	}
	recipients, policy, err := s.PrivateRecipients(id)
	if err != nil {
		return nil, err
	}
	out := make([]any, len(recipients))
	for i, r := range recipients {
		out[i] = map[string]any{"index": float64(r.Index), "fingerprint": r.Fingerprint,
			"kemPublic": r.KEMPublic, "sigPublic": r.SigPublic}
	}
	return map[string]any{"recipients": out, "policy": float64(policy)}, nil
}

func addPrivateRecipient(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	id, err := o.str("compartmentId")
	if err != nil {
		return nil, err
	}
	kem, err := o.str("kemPublic")
	if err != nil {
		return nil, err
	}
	sig, err := o.str("sigPublic")
	if err != nil {
		return nil, err
	}
	if name := o.optString("name"); name != "" {
		data, added, err := s.AddNamedPrivateRecipient(id, name, kem, sig, o.now())
		if err != nil {
			return nil, err
		}
		return map[string]any{"vault": u8(data), "added": map[string]any{
			"index": float64(added.Index), "fingerprint": added.Fingerprint,
			"kemPublic": added.KEMPublic, "sigPublic": added.SigPublic,
		}}, nil
	}
	data, added, err := s.AddPrivateRecipient(id, kem, sig, o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data), "added": map[string]any{
		"index": float64(added.Index), "fingerprint": added.Fingerprint,
		"kemPublic": added.KEMPublic, "sigPublic": added.SigPublic,
	}}, nil
}

func exportAccessBundle(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	compartmentID, err := o.str("compartmentId")
	if err != nil {
		return nil, err
	}
	slotIndex, err := o.integer("slotIndex")
	if err != nil {
		return nil, err
	}
	locator := o.optString("locator")
	data, err := s.ExportAccessBundle(compartmentID, uint32(slotIndex), locator, o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"bundle": u8(data)}, nil
}

func parseAccessBundle(o opts) (map[string]any, error) {
	data, err := o.bytes("bundle")
	if err != nil {
		return nil, err
	}
	bundle, err := app.ParseAccessBundle(data)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"vaultId":          bundle.VaultID,
		"compartmentId":    bundle.CompartmentID,
		"slotIndex":        bundle.SlotIndex,
		"policyGeneration": bundle.PolicyGeneration,
		"ownerEpoch":       bundle.OwnerEpoch,
		"ownerCheckCode":   bundle.OwnerCheckCode,
	}, nil
}

func requireOwnerCheckCode(o opts) (map[string]any, error) {
	data, err := o.bytes("bundle")
	if err != nil {
		return nil, err
	}
	code, err := o.str("code")
	if err != nil {
		return nil, err
	}
	bundle, err := app.ParseAccessBundle(data)
	if err != nil {
		return nil, err
	}
	if err := bundle.RequireOwnerCheckCode(code); err != nil {
		return nil, err
	}
	return map[string]any{"confirmed": true}, nil
}

func revokePrivateRecipient(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	id, err := o.str("compartmentId")
	if err != nil {
		return nil, err
	}
	index, err := o.integer("slotIndex")
	if err != nil {
		return nil, err
	}
	policy, err := o.integer("policy")
	if err != nil {
		return nil, err
	}
	data, err := s.RevokePrivate(id, uint32(index), uint32(policy), o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data)}, nil
}

func moveItem(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	from, err := o.str("fromCompartmentId")
	if err != nil {
		return nil, err
	}
	to, err := o.str("toCompartmentId")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	data, err := s.MoveItem(from, to, name, o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data), "items": itemsView(s)}, nil
}

func fullOwnerCompromiseRotation(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	passphrase, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	values, err := o.list("removed")
	if err != nil {
		return nil, err
	}
	removed := make([]string, len(values))
	for i, v := range values {
		if v.Type() != js.TypeString {
			return nil, fmt.Errorf("%w: removed[%d] must be a string", app.ErrInvalidInput, i)
		}
		removed[i] = v.String()
	}
	data, keyFile, err := s.FullOwnerCompromiseRotation(passphrase, removed, o.optInt("threshold"), o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"vault": u8(data), "ownerKeyFile": u8(keyFile),
		"policy": policyView(s.Policy()), "contacts": contactsView(s.Contacts()), "items": itemsView(s),
	}, nil
}

func rotateVault(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	values, err := o.list("removed")
	if err != nil {
		return nil, err
	}
	removed := make([]string, len(values))
	for i, v := range values {
		if v.Type() != js.TypeString {
			return nil, fmt.Errorf("%w: removed[%d] must be a string", app.ErrInvalidInput, i)
		}
		removed[i] = v.String()
	}
	data, err := s.Rotate(removed, o.optInt("threshold"), o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data), "policy": policyView(s.Policy()), "contacts": contactsView(s.Contacts()), "items": itemsView(s)}, nil
}

func listContacts(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	return map[string]any{"policy": policyView(s.Policy()), "contacts": contactsView(s.Contacts())}, nil
}

func addContact(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	label, err := o.str("label")
	if err != nil {
		return nil, err
	}
	pub, err := o.str("publicKey")
	if err != nil {
		return nil, err
	}
	data, added, err := s.AddContact(app.NewContact{Label: label, PublicKey: pub}, o.optInt("threshold"), o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"vault": u8(data), "policy": policyView(s.Policy()), "contacts": contactsView(s.Contacts()),
		"added": contactsView([]app.ContactInfo{added})[0],
	}, nil
}

func configureRecovery(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	threshold, err := o.integer("threshold")
	if err != nil {
		return nil, err
	}
	list, err := o.list("contacts")
	if err != nil {
		return nil, err
	}
	contacts := make([]app.NewContact, 0, len(list))
	for _, c := range list {
		contacts = append(contacts, app.NewContact{Label: opts{c}.optString("label"), PublicKey: opts{c}.optString("publicKey")})
	}
	data, err := s.ConfigureRecovery(contacts, threshold, o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data), "policy": policyView(s.Policy()), "contacts": contactsView(s.Contacts())}, nil
}

func removeRecovery(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	riskTextVersion, err := o.integer("riskTextVersion")
	if err != nil {
		return nil, err
	}
	data, err := s.RemoveRecovery(uint32(riskTextVersion), o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data), "policy": policyView(s.Policy()), "contacts": contactsView(s.Contacts())}, nil
}

func vaultBytes(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	data, err := s.Bytes()
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data)}, nil
}

func listAuditHistory(o opts) (map[string]any, error) {
	s, _, err := lookup(sessions, o, "session")
	if err != nil {
		return nil, err
	}
	events, details := s.AuditHistory()
	bySeq := make(map[uint64]vault.AuditDetail, len(details))
	for _, detail := range details {
		bySeq[detail.Seq] = detail
	}
	out := make([]any, len(events))
	for i, event := range events {
		entry := map[string]any{"seq": float64(event.Seq), "time": float64(event.Time), "type": event.Type}
		if d, ok := bySeq[event.Seq]; ok {
			entry["detail"] = map[string]any{
				"action": d.Action, "itemId": d.ItemID, "itemName": d.ItemName, "kind": d.Kind,
				"compartmentId": d.CompartmentID, "compartmentName": d.CompartmentName,
				"previousName": d.PreviousName, "destinationId": d.DestinationID, "destinationName": d.DestinationName,
			}
		}
		out[i] = entry
	}
	return map[string]any{"events": out}, nil
}

func verifyVault(o opts) (map[string]any, error) {
	data, err := o.bytes("vault")
	if err != nil {
		return nil, err
	}
	var seen *app.SeenHead
	if v := o.v.Get("seenHead"); v.Type() == js.TypeString {
		seq, err := o.integer("seenSeq")
		if err != nil || seq < 0 {
			return nil, fmt.Errorf("%w: seenSeq must accompany seenHead", app.ErrInvalidInput)
		}
		seen = &app.SeenHead{Seq: uint64(seq), Hash: v.String()}
	}
	rep, history, err := app.VerifyVaultHistory(data, seen)
	if err != nil {
		return nil, err
	}
	unproven := make([]any, len(rep.Unproven))
	for i, n := range rep.Unproven {
		unproven[i] = float64(n)
	}
	return map[string]any{
		"vaultId": rep.VaultID, "policy": policyView(rep.Policy), "events": rep.Events,
		"head": rep.Head, "headSeq": float64(rep.HeadSeq), "unproven": unproven, "history": string(history),
	}, nil
}

func unlockScoped(o opts) (map[string]any, error) {
	data, err := o.bytes("vault")
	if err != nil {
		return nil, err
	}
	keyFile, err := o.bytes("keyFile")
	if err != nil {
		return nil, err
	}
	pass, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	id, err := o.str("compartmentId")
	if err != nil {
		return nil, err
	}
	index, err := o.integer("slotIndex")
	if err != nil {
		return nil, err
	}
	if bundleValue := o.v.Get("bundle"); !bundleValue.IsUndefined() && !bundleValue.IsNull() {
		bundle, err := bytesOf(bundleValue, "bundle")
		if err != nil {
			return nil, err
		}
		code, err := o.str("ownerCheckCode")
		if err != nil {
			return nil, err
		}
		s, err := app.UnlockScopedWithBundle(data, keyFile, pass, bundle, code)
		if err != nil {
			return nil, err
		}
		handle := register(scopedSessions, s)
		c := s.Compartment()
		return map[string]any{"session": float64(handle), "compartment": map[string]any{
			"id": c.ID, "name": c.Name, "description": c.Description, "created": float64(c.Created),
		}, "items": []any{}}, nil
	}
	s, err := app.UnlockScoped(data, keyFile, pass, id, index)
	if err != nil {
		return nil, err
	}
	handle := register(scopedSessions, s)
	c := s.Compartment()
	items := make([]any, len(c.Items))
	for i, it := range c.Items {
		items[i] = map[string]any{"id": it.ID, "name": it.Name, "kind": it.Kind, "mime": it.MIME, "modified": float64(it.Modified)}
	}
	return map[string]any{"session": float64(handle), "compartment": map[string]any{
		"id": c.ID, "name": c.Name, "description": c.Description, "created": float64(c.Created),
	}, "items": items}, nil
}

func lockScoped(o opts) (map[string]any, error) {
	_, id, err := lookup(scopedSessions, o, "session")
	if err != nil {
		return nil, err
	}
	if s, ok := drop(scopedSessions, id); ok {
		s.Close()
	}
	return nil, nil
}

func listScopedItems(o opts) (map[string]any, error) {
	s, _, err := lookup(scopedSessions, o, "session")
	if err != nil {
		return nil, err
	}
	c := s.Compartment()
	items := make([]any, len(c.Items))
	for i, it := range c.Items {
		items[i] = map[string]any{"id": it.ID, "name": it.Name, "kind": it.Kind, "mime": it.MIME, "modified": float64(it.Modified)}
	}
	return map[string]any{"items": items}, nil
}

func getScopedItem(o opts) (map[string]any, error) {
	s, _, err := lookup(scopedSessions, o, "session")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	it, err := s.Get(name)
	if err != nil {
		return nil, err
	}
	data, err := it.Data()
	if err != nil {
		return nil, err
	}
	defer clear(data)
	out := map[string]any{"kind": it.Kind, "mime": it.MIME, "data": u8(data)}
	if it.Kind != vault.KindDocument {
		out["text"] = string(data)
	}
	return out, nil
}

func putScopedItem(o opts) (map[string]any, error) {
	s, _, err := lookup(scopedSessions, o, "session")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	value, err := o.bytes("value")
	if err != nil {
		return nil, err
	}
	defer clear(value)
	kind := o.optString("kind")
	if kind == "" {
		kind = vault.KindPassword
	}
	_, err = s.Put(name, kind, value, o.optString("mime"), o.flag("replace"), o.now())
	if err != nil {
		return nil, err
	}
	data, err := s.Bytes()
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data)}, nil
}

func removeScopedItem(o opts) (map[string]any, error) {
	s, _, err := lookup(scopedSessions, o, "session")
	if err != nil {
		return nil, err
	}
	name, err := o.str("name")
	if err != nil {
		return nil, err
	}
	if err := s.Remove(name, o.now()); err != nil {
		return nil, err
	}
	data, err := s.Bytes()
	if err != nil {
		return nil, err
	}
	return map[string]any{"vault": u8(data)}, nil
}

func recoveryRequest(o opts) (map[string]any, error) {
	data, err := o.bytes("vault")
	if err != nil {
		return nil, err
	}
	pass, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	r, err := app.NewRecoveryRequest(data, pass, o.now())
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"request": u8(r.Request), "keyFile": u8(r.KeyFile), "fingerprint": r.Fingerprint,
		"vaultId": r.VaultID, "policy": policyView(r.Policy),
	}, nil
}

func openShare(o opts) (map[string]any, error) {
	data, err := o.bytes("vault")
	if err != nil {
		return nil, err
	}
	keyFile, err := o.bytes("keyFile")
	if err != nil {
		return nil, err
	}
	pass, err := o.bytes("passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	req, err := o.bytes("request")
	if err != nil {
		return nil, err
	}
	offer, err := app.OpenShare(data, keyFile, pass, req)
	if err != nil {
		return nil, err
	}
	d := offer.Details
	return map[string]any{
		"offer": float64(register(offers, offer)),
		"details": map[string]any{
			"vaultId": d.VaultID, "index": d.Index, "policy": policyView(d.Policy),
			"requestFingerprint": d.RequestFingerprint,
		},
	}, nil
}

func releaseShare(o opts) (map[string]any, error) {
	offer, _, err := lookup(offers, o, "offer")
	if err != nil {
		return nil, err
	}
	data, err := offer.Release()
	if err != nil {
		return nil, err
	}
	return map[string]any{"share": u8(data)}, nil
}

func closeShare(o opts) (map[string]any, error) {
	_, id, err := lookup(offers, o, "offer")
	if err != nil {
		return nil, err
	}
	if offer, ok := drop(offers, id); ok {
		offer.Close()
	}
	return nil, nil
}

func recoverVault(o opts) (map[string]any, error) {
	data, err := o.bytes("vault")
	if err != nil {
		return nil, err
	}
	req, err := o.bytes("request")
	if err != nil {
		return nil, err
	}
	keyFile, err := o.bytes("keyFile")
	if err != nil {
		return nil, err
	}
	keyPass, err := o.bytes("keyPassphrase")
	if err != nil {
		return nil, err
	}
	defer clear(keyPass)
	newPass, err := o.bytes("newPassphrase")
	if err != nil {
		return nil, err
	}
	defer clear(newPass)
	list, err := o.list("shares")
	if err != nil {
		return nil, err
	}
	var shares [][]byte
	for i, s := range list {
		b, err := bytesOf(s, fmt.Sprintf("shares[%d]", i))
		if err != nil {
			return nil, err
		}
		shares = append(shares, b)
	}
	res, stats, err := app.Recover(app.RecoverParams{Vault: data, Request: req, KeyFile: keyFile, KeyPassphrase: keyPass,
		Shares: shares, NewPassphrase: newPass, Now: o.now()})
	if err != nil {
		return map[string]any{"returned": stats.Returned, "usable": stats.Usable}, err
	}
	upgraded, migrated, err := res.Session.MigrateCompartments(o.now())
	if err != nil {
		res.Session.Close()
		return nil, err
	}
	if migrated {
		res.Vault = upgraded
	}
	id := register(sessions, res.Session)
	out := sessionView(id, res.Session)
	out["vault"], out["ownerKeyFile"] = u8(res.Vault), u8(res.OwnerKeyFile)
	out["returned"], out["usable"] = res.Returned, res.Usable
	out["migrated"] = migrated
	return out, nil
}
