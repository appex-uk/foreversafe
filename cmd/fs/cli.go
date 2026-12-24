package main

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/appexuk/foreversafe/internal/app"
	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/heads"
	"github.com/appexuk/foreversafe/internal/storage"
	"github.com/appexuk/foreversafe/internal/vault"
)

// minPassphrase is the shortest passphrase accepted for a new key file.
const minPassphrase = 12

var errUsage = errors.New("usage")

type env struct {
	Stdout, Stderr io.Writer
	Now            func() time.Time
	Passphrase     func(prompt string) ([]byte, error)
	// Value reads a secret value without echo from a terminal, or all of
	// standard input when it is piped.
	Value func(prompt string) ([]byte, error)
	// Confirm asks a yes/no question; only the answer "yes" counts.
	Confirm func(prompt string) (bool, error)
	// Heads remembers the highest audit head seen per vault, to catch a rolled-back copy.
	// Nil switches that protection off.
	Heads *heads.Store
}

const usage = `usage: fs <command> [flags]

commands:
  keygen -o FILE                 create a recovery contact's key file and public key (FILE.pub)
  init   -o VAULT -t K -contact NAME=PUBKEYFILE ...
                                 create a vault with a K-of-N recovery circle
  verify VAULT                   check a vault's structure and signed audit chain
  add    [flags] NAME [VALUE]    store a password, note or document (VALUE is read from the
                                 terminal or stdin if omitted; use -file for documents)
  list   [flags]                 list stored items
  remove [flags] [-y] NAME       delete an item (asks first unless -y)
  rename [flags] OLD NEW         give an item a new name
  rotate [flags] [-remove NAME] [-t K] [-y]
                                 replace the vault secret, re-encrypt the contents and
                                 reissue shares to all contacts except those named with -remove
  get    [flags] NAME            print an item (or write it with -o FILE)
  export -vault VAULT -o FILE    verify a vault and write a byte-identical copy
  import -o VAULT FILE           verify a vault file and store a byte-identical copy
  contacts [flags]               list recovery contacts and their key fingerprints
  add-contact [flags] -contact NAME=PUBKEYFILE [-t K]
                                 add a recovery contact: re-splits the vault secret and
                                 reissues every contact's share under a new share set

recovery (needs the vault file and K contacts, not the owner key):
  recover-request -vault VAULT -o BASE
                                 recoverer: write BASE.request and BASE.key, then send
                                 BASE.request to each contact
  release-share -vault VAULT -key CONTACT.key -request FILE -o RETURN
                                 contact: check the request and return your share
  recover -vault VAULT -key BASE.key -request BASE.request -share RETURN ... -o NEWVAULT
                                 recoverer: rebuild the vault with new owner keys

add, list, get, remove and rename take -vault FILE and -key OWNER_KEY_FILE. They default
to the environment variables FOREVERSAFE_VAULT and FOREVERSAFE_OWNER_KEY, and the key
file defaults to VAULT.owner.key as created by init. Flags go before NAME.

Rollback protection: every command that reads a vault remembers the newest history it has
seen (in $FOREVERSAFE_STATE, else heads.json in your user config directory) and refuses an
older or diverging copy of the same vault. Pass -accept-rollback to trust such a copy on
purpose; it then becomes the reference.
`

func run(e env, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(e.Stderr, usage)
		return errUsage
	}
	switch args[0] {
	case "keygen":
		return runKeygen(e, args[1:])
	case "init":
		return runInit(e, args[1:])
	case "verify":
		return runVerify(e, args[1:])
	case "add":
		return runAdd(e, args[1:])
	case "list":
		return runList(e, args[1:])
	case "get":
		return runGet(e, args[1:])
	case "remove":
		return runRemove(e, args[1:])
	case "rename":
		return runRename(e, args[1:])
	case "rotate":
		return runRotate(e, args[1:])
	case "export":
		return runExport(e, args[1:])
	case "import":
		return runImport(e, args[1:])
	case "contacts":
		return runContacts(e, args[1:])
	case "add-contact":
		return runAddContact(e, args[1:])
	case "recover-request":
		return runRecoverRequest(e, args[1:])
	case "release-share":
		return runReleaseShare(e, args[1:])
	case "recover":
		return runRecover(e, args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(e.Stdout, usage)
		return nil
	}
	fmt.Fprintf(e.Stderr, "unknown command %q\n\n%s", args[0], usage)
	return errUsage
}

func newFlags(e env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	return fs
}

// acceptFlag registers -accept-rollback, for commands that read a vault.
func acceptFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("accept-rollback", false, "trust this copy even if it is older than, or diverges from, one seen before")
}

// track compares a vault's head with the newest this machine has seen and remembers the newest.
// An older or diverging copy is refused unless accept is set.
func (e env) track(path string, v *vault.Vault, accept bool) error {
	if e.Heads == nil {
		return nil
	}
	rep, err := v.Verify(nil)
	if err != nil {
		return fmt.Errorf("%s FAILED verification: %w", path, err)
	}
	verdict, err := e.Heads.Observe(fmt.Sprintf("%x", []byte(v.VaultID)), rep, e.Now().Unix(), accept)
	var diverged *heads.DivergedError
	switch {
	case errors.As(err, &diverged):
		return fmt.Errorf("%s: %w.\n  Someone may have put back an old copy of this vault, and later changes (such as a removed contact)\n  may be missing from it. If you know why, run the command again with -accept-rollback to trust\n  this copy from now on", path, err)
	case err != nil:
		return fmt.Errorf("could not check %s against the history seen before (rollback protection, %s): %w", path, e.Heads.Path, err)
	}
	if verdict == heads.Rollback || verdict == heads.Fork {
		fmt.Fprintf(e.Stderr, "warning: trusting %s although it is a %s of a history seen before (-accept-rollback); it is the reference from now on.\n", path, verdict)
	}
	return nil
}

// remember records the head of a vault this program has just written. A failure is only reported:
// the vault itself was saved.
func (e env) remember(path string, v *vault.Vault) {
	if err := e.track(path, v, false); err != nil {
		fmt.Fprintf(e.Stderr, "warning: the change is saved, but its history could not be remembered: %v\n", err)
	}
}

func (e env) rememberData(path string, data []byte) {
	v, err := vault.Parse(data)
	if err != nil {
		fmt.Fprintf(e.Stderr, "warning: the change is saved, but its history could not be remembered: %v\n", err)
		return
	}
	e.remember(path, v)
}

func (e env) trackData(path string, data []byte, accept bool) error {
	v, err := vault.Parse(data)
	if err != nil {
		return err
	}
	return e.track(path, v, accept)
}

// updateTracked is an exclusive read-modify-write of a vault file that first checks the current
// file against the remembered history. fn returns the new bytes and the vault they hold.
func updateTracked(e env, vaultPath string, accept bool, fn func(*vault.Vault) ([]byte, *vault.Vault, error)) error {
	var final *vault.Vault
	err := storage.File{Path: vaultPath}.Update(func(current []byte) ([]byte, error) {
		v, err := vault.Parse(current)
		if err != nil {
			return nil, err
		}
		if err := e.track(vaultPath, v, accept); err != nil {
			return nil, err
		}
		data, nv, err := fn(v)
		if err != nil {
			return nil, err
		}
		final = nv
		return data, nil
	})
	if err != nil {
		return err
	}
	e.remember(vaultPath, final)
	return nil
}

func updateTrackedData(e env, vaultPath string, accept bool, fn func([]byte) ([]byte, error)) error {
	var final []byte
	err := storage.File{Path: vaultPath}.Update(func(current []byte) ([]byte, error) {
		v, err := vault.Parse(current)
		if err != nil {
			return nil, err
		}
		if err := e.track(vaultPath, v, accept); err != nil {
			return nil, err
		}
		data, err := fn(current)
		if err != nil {
			return nil, err
		}
		final = data
		return data, nil
	})
	if err != nil {
		return err
	}
	e.rememberData(vaultPath, final)
	return nil
}

func fingerprintString(fp []byte) string {
	h := fmt.Sprintf("%x", fp)
	var groups []string
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, " ")
}

func fingerprintText(h string) string {
	var groups []string
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, " ")
}

// newPassphrase prompts twice and enforces a minimum length.
func newPassphrase(e env, what string) ([]byte, error) {
	a, err := e.Passphrase("New passphrase for " + what)
	if err != nil {
		return nil, err
	}
	b, err := e.Passphrase("Confirm passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(b)
	if !bytes.Equal(a, b) {
		clear(a)
		return nil, errors.New("passphrases do not match")
	}
	if len(a) < minPassphrase {
		clear(a)
		return nil, fmt.Errorf("passphrase must be at least %d characters", minPassphrase)
	}
	return a, nil
}

// kdfParams chooses key-file KDF parameters; tests lower the cost.
var kdfParams = crypto.DefaultKDFParams

func writeKeyFile(path, kind string, seed, passphrase []byte) error {
	params, err := kdfParams()
	if err != nil {
		return err
	}
	kf, err := crypto.ProtectKeyFile(kind, seed, passphrase, params)
	if err != nil {
		return err
	}
	data, err := kf.Marshal()
	if err != nil {
		return err
	}
	return storage.File{Path: path}.Create(append(data, '\n'))
}

func runKeygen(e env, args []string) error {
	fs := newFlags(e, "keygen")
	out := fs.String("o", "", "key file to create (required)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *out == "" || fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, "keygen needs -o FILE")
		return errUsage
	}
	pubPath := strings.TrimSuffix(*out, ".key") + ".pub"
	if pubPath == *out {
		pubPath = *out + ".pub"
	}
	for _, p := range []string{*out, pubPath} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%w: %s", storage.ErrExists, p)
		}
	}

	pass, err := newPassphrase(e, "this key file")
	if err != nil {
		return err
	}
	defer clear(pass)
	key, err := crypto.GenerateKEMKey()
	if err != nil {
		return err
	}
	seed, err := key.Bytes()
	if err != nil {
		return err
	}
	defer clear(seed)
	if err := writeKeyFile(*out, crypto.KindContact, seed, pass); err != nil {
		return err
	}
	pub := key.PublicKey()
	text, _ := crypto.Bytes(pub.Bytes()).MarshalText()
	if err := (storage.File{Path: pubPath}).Create(append(text, '\n')); err != nil {
		os.Remove(*out)
		return err
	}
	fp := crypto.Fingerprint(pub)
	fmt.Fprintf(e.Stdout, "Key file:    %s  (keep private; you need it and its passphrase to help with a recovery)\n", *out)
	fmt.Fprintf(e.Stdout, "Public key:  %s  (send this to the vault owner)\n", pubPath)
	fmt.Fprintf(e.Stdout, "Fingerprint: %s\n", fingerprintString(fp[:]))
	fmt.Fprintln(e.Stdout, "Read the fingerprint to the owner over a channel they trust so they can confirm it.")
	return nil
}

type repeatedFlag []string

func (c *repeatedFlag) String() string     { return strings.Join(*c, ",") }
func (c *repeatedFlag) Set(v string) error { *c = append(*c, v); return nil }

func readPublicKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b crypto.Bytes
	if err := b.UnmarshalText(bytes.TrimSpace(data)); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := crypto.ParseKEMPublicKey(b); err != nil {
		return nil, fmt.Errorf("%s: not an ML-KEM-768 public key: %w", path, err)
	}
	return b, nil
}

func runInit(e env, args []string) error {
	fs := newFlags(e, "init")
	out := fs.String("o", "", "vault file to create (required)")
	k := fs.Int("t", 0, "threshold: contacts needed to recover (required)")
	ownerPath := fs.String("owner-key", "", "owner key file to create (default: VAULT.owner.key)")
	var contacts repeatedFlag
	fs.Var(&contacts, "contact", "recovery contact as NAME=PUBLIC_KEY_FILE (repeat for each contact)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *out == "" || *k == 0 || len(contacts) == 0 || fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, "init needs -o VAULT, -t K and at least two -contact NAME=PUBKEYFILE")
		return errUsage
	}
	if *ownerPath == "" {
		*ownerPath = strings.TrimSuffix(*out, ".fsv") + ".owner.key"
	}
	for _, p := range []string{*out, *ownerPath} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%w: %s", storage.ErrExists, p)
		}
	}

	inputs := make([]app.NewContact, 0, len(contacts))
	for _, c := range contacts {
		name, path, ok := strings.Cut(c, "=")
		if !ok || name == "" || path == "" {
			return fmt.Errorf("contact %q must look like NAME=PUBLIC_KEY_FILE", c)
		}
		pub, err := readPublicKey(path)
		if err != nil {
			return err
		}
		text, _ := crypto.Bytes(pub).MarshalText()
		inputs = append(inputs, app.NewContact{Label: name, PublicKey: string(text)})
	}
	pass, err := newPassphrase(e, "the owner key file")
	if err != nil {
		return err
	}
	defer clear(pass)
	created, err := app.CreateVault(app.CreateParams{
		Threshold:  *k,
		Contacts:   inputs,
		Passphrase: pass,
		Now:        e.Now().Unix(),
	})
	if err != nil {
		return err
	}
	defer created.Session.Close()
	if err := (storage.File{Path: *ownerPath}).Create(created.OwnerKeyFile); err != nil {
		return err
	}
	if err := (storage.File{Path: *out}).Create(created.Vault); err != nil {
		os.Remove(*ownerPath)
		return err
	}
	verified, err := app.VerifyVault(created.Vault)
	if err != nil {
		return err
	}
	e.rememberData(*out, created.Vault)
	fmt.Fprintf(e.Stdout, "Created %s: %d of %d recovery contacts, share set %d.\n", *out, verified.Policy.Threshold, verified.Policy.Total, verified.Policy.ShareSet)
	fmt.Fprintf(e.Stdout, "Owner key file: %s\n\n", *ownerPath)
	fmt.Fprintln(e.Stdout, "Confirm each fingerprint with its contact over a channel you trust:")
	for i, c := range created.Contacts {
		fp, _ := hex.DecodeString(c.Fingerprint)
		fmt.Fprintf(e.Stdout, "  %d  %-16s %s\n", i+1, c.Label, fingerprintString(fp))
	}
	fmt.Fprintf(e.Stdout, "\nKeep the vault file and the owner key file secret and back them up separately.\n")
	fmt.Fprintf(e.Stdout, "Anyone with the owner key file and its passphrase can open the vault; %d contacts together can recover it without them.\n", verified.Policy.Threshold)
	return nil
}

func runVerify(e env, args []string) error {
	fs := newFlags(e, "verify")
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(e.Stderr, "verify needs one VAULT file")
		return errUsage
	}
	path := filepath.Clean(fs.Arg(0))
	data, err := storage.File{Path: path}.Read()
	if err != nil {
		return err
	}
	v, err := vault.Parse(data)
	if err != nil {
		return err
	}
	rep, err := v.Verify(nil)
	if err != nil {
		return fmt.Errorf("%s FAILED verification: %w", path, err)
	}
	fmt.Fprintf(e.Stdout, "%s: OK\n", path)
	fmt.Fprintf(e.Stdout, "  vault id:  %x\n", []byte(v.VaultID))
	fmt.Fprintf(e.Stdout, "  recovery:  %d of %d contacts, share set %d\n", rep.Threshold, rep.Total, rep.ShareSet)
	fmt.Fprintf(e.Stdout, "  audit:     %d signed events, head %x\n", rep.Length, rep.Head.Hash[:8])
	if len(rep.Unproven) > 0 {
		fmt.Fprintf(e.Stdout, "  note:      owner replaced at event(s) %v; the proof needs the vault secret to check\n", rep.Unproven)
	}
	fmt.Fprintln(e.Stdout, "  Signatures and links are checked; contents are not decrypted.")
	if e.Heads == nil {
		fmt.Fprintln(e.Stdout, "  This cannot detect a rollback to an older copy (no history is remembered on this machine).")
	}
	return e.track(path, v, *accept)
}

// vaultFlags registers -vault and -key with their environment defaults.
func vaultFlags(fs *flag.FlagSet) (vaultPath, keyPath *string) {
	vaultPath = fs.String("vault", os.Getenv("FOREVERSAFE_VAULT"), "vault file (default $FOREVERSAFE_VAULT)")
	keyPath = fs.String("key", os.Getenv("FOREVERSAFE_OWNER_KEY"), "owner key file (default $FOREVERSAFE_OWNER_KEY, else VAULT.owner.key)")
	return
}

func resolvePaths(e env, vaultPath, keyPath string) (string, string, error) {
	if vaultPath == "" {
		fmt.Fprintln(e.Stderr, "no vault: pass -vault FILE or set FOREVERSAFE_VAULT")
		return "", "", errUsage
	}
	if keyPath == "" {
		keyPath = strings.TrimSuffix(vaultPath, ".fsv") + ".owner.key"
	}
	return vaultPath, keyPath, nil
}

// loadOwner unlocks the owner key file with a passphrase prompt.
func loadOwner(e env, keyPath string) (*crypto.OwnerKeys, error) {
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	kf, err := crypto.ParseKeyFile(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyPath, err)
	}
	if kf.Kind != crypto.KindOwner {
		return nil, fmt.Errorf("%s is a %s key file, not an owner key file", keyPath, kf.Kind)
	}
	pass, err := e.Passphrase("Owner key passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	seed, err := kf.Unprotect(pass)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return crypto.OwnerKeysFromSeed(seed)
}

// openReadOnly parses and unlocks a vault without modifying it.
func openReadOnly(e env, vaultPath, keyPath string, accept bool) (*vault.Unlocked, error) {
	owner, err := loadOwner(e, keyPath)
	if err != nil {
		return nil, err
	}
	data, err := storage.File{Path: vaultPath}.Read()
	if err != nil {
		return nil, err
	}
	v, err := vault.Parse(data)
	if err != nil {
		return nil, err
	}
	if err := e.track(vaultPath, v, accept); err != nil {
		return nil, err
	}
	return vault.Open(v, owner)
}

func readOwnerKeyPass(e env, keyPath string) ([]byte, []byte, error) {
	keyFile, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	pass, err := e.Passphrase("Owner key passphrase")
	if err != nil {
		return nil, nil, err
	}
	return keyFile, pass, nil
}

func openAppReadOnly(e env, vaultPath, keyPath string, accept bool) (*app.Session, error) {
	keyFile, pass, err := readOwnerKeyPass(e, keyPath)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	vaultData, err := storage.File{Path: vaultPath}.Read()
	if err != nil {
		return nil, err
	}
	v, err := vault.Parse(vaultData)
	if err != nil {
		return nil, err
	}
	if err := e.track(vaultPath, v, accept); err != nil {
		return nil, err
	}
	return app.Unlock(vaultData, keyFile, pass)
}

func rejectItemLayout(u *vault.Unlocked) error {
	if u.IsItemLayout() {
		return errors.New("this CLI does not support item-layout vaults yet; use a compatible client or open a v1/v2 vault")
	}
	return nil
}

func runAdd(e env, args []string) error {
	fs := newFlags(e, "add")
	vaultArg, keyArg := vaultFlags(fs)
	kind := fs.String("kind", "", "password (default), note, or document (default with -file)")
	mime := fs.String("mime", "", "media type to record with a document")
	file := fs.String("file", "", "read the value from this file (for documents)")
	replace := fs.Bool("replace", false, "overwrite an existing item of the same name")
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() < 1 || fs.NArg() > 2 || (*file != "" && fs.NArg() != 1) {
		fmt.Fprintln(e.Stderr, "add needs NAME and either VALUE, -file FILE, or a value on stdin")
		return errUsage
	}
	vaultPath, keyPath, err := resolvePaths(e, *vaultArg, *keyArg)
	if err != nil {
		return err
	}
	if *kind == "" {
		*kind = "password"
		if *file != "" {
			*kind = "document"
		}
	}
	name := fs.Arg(0)

	keyFile, pass, err := readOwnerKeyPass(e, keyPath)
	if err != nil {
		return err
	}
	defer clear(pass)
	var value []byte
	switch {
	case fs.NArg() == 2:
		value = []byte(fs.Arg(1))
	case *file != "":
		if value, err = os.ReadFile(*file); err != nil {
			return err
		}
	default:
		if value, err = e.Value("Value for " + name); err != nil {
			return err
		}
		if *kind != "document" { // a terminal or heredoc adds a final newline
			value = bytes.TrimSuffix(bytes.TrimSuffix(value, []byte("\n")), []byte("\r"))
		}
	}
	defer clear(value)

	var events int
	err = updateTrackedData(e, vaultPath, *accept, func(data []byte) ([]byte, error) {
		session, err := app.Unlock(data, keyFile, pass)
		if err != nil {
			return nil, err
		}
		defer session.Close()
		updated, err := session.PutItem(app.ItemInput{Kind: *kind, Name: name, Value: value, MIME: *mime}, *replace, e.Now().Unix())
		if err != nil {
			return nil, err
		}
		verified, err := app.VerifyVault(updated)
		if err != nil {
			return nil, err
		}
		events = verified.Events
		return updated, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Stored %s %q in %s (audit event %d).\n", *kind, name, vaultPath, events-1)
	return nil
}

func runList(e env, args []string) error {
	fs := newFlags(e, "list")
	vaultArg, keyArg := vaultFlags(fs)
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	vaultPath, keyPath, err := resolvePaths(e, *vaultArg, *keyArg)
	if err != nil {
		return err
	}
	session, err := openAppReadOnly(e, vaultPath, keyPath, *accept)
	if err != nil {
		return err
	}
	defer session.Close()
	if session.IsItemLayout() {
		return app.ErrItemLayoutUnsupported
	}
	items := session.Items()
	if len(items) == 0 {
		fmt.Fprintln(e.Stdout, "No items.")
		return nil
	}
	for _, it := range items {
		fmt.Fprintf(e.Stdout, "%-32s %-9s %s\n", it.Name, it.Kind, time.Unix(it.Modified, 0).UTC().Format("2006-01-02 15:04:05Z"))
	}
	return nil
}

func runGet(e env, args []string) error {
	fs := newFlags(e, "get")
	vaultArg, keyArg := vaultFlags(fs)
	out := fs.String("o", "", "write the value to this new file instead of standard output")
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(e.Stderr, "get needs NAME")
		return errUsage
	}
	vaultPath, keyPath, err := resolvePaths(e, *vaultArg, *keyArg)
	if err != nil {
		return err
	}
	session, err := openAppReadOnly(e, vaultPath, keyPath, *accept)
	if err != nil {
		return err
	}
	defer session.Close()
	if session.IsItemLayout() {
		return app.ErrItemLayoutUnsupported
	}
	it, err := session.Get(fs.Arg(0))
	if err != nil {
		return err
	}
	data := slices.Clone(it.Data)
	defer clear(data)
	if *out != "" {
		return storage.File{Path: *out}.Create(data)
	}
	if it.Kind != "document" {
		data = append(data, '\n')
	}
	_, err = e.Stdout.Write(data)
	return err
}

func readVault(path string) (*vault.Vault, error) {
	data, err := storage.File{Path: path}.Read()
	if err != nil {
		return nil, err
	}
	return vault.Parse(data)
}

// loadKEMKeyFile unlocks a contact-kind key file with a passphrase prompt.
func loadKEMKeyFile(e env, path, prompt string) (hpke.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	kf, err := crypto.ParseKeyFile(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if kf.Kind != crypto.KindContact {
		return nil, fmt.Errorf("%s is a %s key file; a contact or recovery key file is needed", path, kf.Kind)
	}
	pass, err := e.Passphrase(prompt)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	seed, err := kf.Unprotect(pass)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return crypto.KEMKeyFromSeed(seed)
}

func shortID(b []byte) string { return fmt.Sprintf("%x", b[:8]) }

func runRecoverRequest(e env, args []string) error {
	fs := newFlags(e, "recover-request")
	vaultPath := fs.String("vault", os.Getenv("FOREVERSAFE_VAULT"), "vault file to recover (default $FOREVERSAFE_VAULT)")
	base := fs.String("o", "", "base name for the files to create: BASE.request and BASE.key (required)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *vaultPath == "" || *base == "" || fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, "recover-request needs -vault VAULT and -o BASE")
		return errUsage
	}
	reqPath, keyPath := *base+".request", *base+".key"
	for _, p := range []string{reqPath, keyPath} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%w: %s", storage.ErrExists, p)
		}
	}
	vaultData, err := storage.File{Path: *vaultPath}.Read()
	if err != nil {
		return err
	}
	pass, err := newPassphrase(e, "the one-time recovery key")
	if err != nil {
		return err
	}
	defer clear(pass)
	request, err := app.NewRecoveryRequest(vaultData, pass, e.Now().Unix())
	if err != nil {
		return err
	}
	if err := (storage.File{Path: keyPath}).Create(request.KeyFile); err != nil {
		return err
	}
	if err := (storage.File{Path: reqPath}).Create(request.Request); err != nil {
		os.Remove(keyPath)
		return err
	}
	fmt.Fprintf(e.Stdout, "Recovery request for vault %s: %d of %d contacts needed, share set %d.\n", request.VaultID, request.Policy.Threshold, request.Policy.Total, request.Policy.ShareSet)
	fmt.Fprintf(e.Stdout, "Request file: %s   (send this to your contacts)\n", reqPath)
	fmt.Fprintf(e.Stdout, "Recovery key: %s   (keep private until recovery is finished, then delete it)\n", keyPath)
	fmt.Fprintf(e.Stdout, "Request fingerprint: %s\n", fingerprintText(request.Fingerprint))
	fmt.Fprintln(e.Stdout, "Tell each contact this fingerprint by a channel they trust (for example a phone call) so they can confirm the request is yours.")
	return nil
}

func runReleaseShare(e env, args []string) error {
	fs := newFlags(e, "release-share")
	vaultPath := fs.String("vault", os.Getenv("FOREVERSAFE_VAULT"), "vault file (default $FOREVERSAFE_VAULT)")
	keyPath := fs.String("key", "", "your contact key file (required)")
	reqPath := fs.String("request", "", "recovery request file (required)")
	out := fs.String("o", "", "file to write your returned share to (required)")
	yes := fs.Bool("y", false, "do not ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *vaultPath == "" || *keyPath == "" || *reqPath == "" || *out == "" || fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, "release-share needs -vault, -key, -request and -o")
		return errUsage
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%w: %s", storage.ErrExists, *out)
	}
	vaultData, err := storage.File{Path: *vaultPath}.Read()
	if err != nil {
		return err
	}
	reqData, err := os.ReadFile(*reqPath)
	if err != nil {
		return err
	}
	keyFile, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	pass, err := e.Passphrase("Your key file passphrase")
	if err != nil {
		return err
	}
	defer clear(pass)
	offer, err := app.OpenShare(vaultData, keyFile, pass, reqData)
	if err != nil {
		return err
	}
	defer offer.Close()
	details := offer.Details
	fmt.Fprintf(e.Stdout, "Vault:                %s\n", details.VaultID)
	fmt.Fprintf(e.Stdout, "Your share:           %d of %d (any %d contacts can recover), share set %d\n", details.Index, details.Policy.Total, details.Policy.Threshold, details.Policy.ShareSet)
	fmt.Fprintf(e.Stdout, "Request fingerprint:  %s\n", fingerprintText(details.RequestFingerprint))
	fmt.Fprintln(e.Stdout, "Release your share only if the owner confirmed this fingerprint to you by a channel you trust.")
	if !*yes {
		ok, err := e.Confirm("Release your share?")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("cancelled; nothing was written")
		}
	}
	data, err := offer.Release()
	if err != nil {
		return err
	}
	if err := (storage.File{Path: *out}).Create(data); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Wrote %s. Send it to the person who made the request.\n", *out)
	return nil
}

func runRecover(e env, args []string) error {
	fs := newFlags(e, "recover")
	vaultPath := fs.String("vault", os.Getenv("FOREVERSAFE_VAULT"), "vault file to recover (default $FOREVERSAFE_VAULT)")
	keyPath := fs.String("key", "", "the recovery key file from recover-request (required)")
	reqPath := fs.String("request", "", "the recovery request file (required)")
	out := fs.String("o", "", "new vault file to write (required)")
	ownerPath := fs.String("owner-key", "", "new owner key file to create (default: NEWVAULT.owner.key)")
	accept := acceptFlag(fs)
	var shares repeatedFlag
	fs.Var(&shares, "share", "share-return file from a contact (repeat for each)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *vaultPath == "" || *keyPath == "" || *reqPath == "" || *out == "" || len(shares) == 0 || fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, "recover needs -vault, -key, -request, -o and at least one -share")
		return errUsage
	}
	if *ownerPath == "" {
		*ownerPath = strings.TrimSuffix(*out, ".fsv") + ".owner.key"
	}
	for _, p := range []string{*out, *ownerPath} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%w: %s", storage.ErrExists, p)
		}
	}

	vaultData, err := storage.File{Path: *vaultPath}.Read()
	if err != nil {
		return err
	}
	if err := e.trackData(*vaultPath, vaultData, *accept); err != nil {
		return err
	}
	reqData, err := os.ReadFile(*reqPath)
	if err != nil {
		return err
	}
	keyFile, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	keyPass, err := e.Passphrase("Recovery key passphrase")
	if err != nil {
		return err
	}
	defer clear(keyPass)
	var shareData [][]byte
	for _, p := range []string(shares) {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		shareData = append(shareData, data)
	}
	newPass, err := newPassphrase(e, "the new owner key file")
	if err != nil {
		return err
	}
	defer clear(newPass)
	result, stats, err := app.Recover(app.RecoverParams{
		Vault:         vaultData,
		Request:       reqData,
		KeyFile:       keyFile,
		KeyPassphrase: keyPass,
		Shares:        shareData,
		NewPassphrase: newPass,
		Now:           e.Now().Unix(),
	})
	if err != nil {
		if stats.Returned > 0 {
			report, verifyErr := app.VerifyVault(vaultData)
			needed := len(shareData)
			if verifyErr == nil {
				needed = report.Policy.Threshold
			}
			fmt.Fprintf(e.Stderr, "%d share files given, %d usable, %d needed.\n", stats.Returned, stats.Usable, needed)
		}
		return err
	}
	defer result.Session.Close()
	if err := (storage.File{Path: *ownerPath}).Create(result.OwnerKeyFile); err != nil {
		return err
	}
	if err := (storage.File{Path: *out}).Create(result.Vault); err != nil {
		os.Remove(*ownerPath)
		return err
	}
	e.rememberData(*out, result.Vault)
	report, err := app.VerifyVault(result.Vault)
	if err != nil {
		return err
	}

	fmt.Fprintf(e.Stdout, "Recovered vault %s with %d of %d usable shares: %d items, %d contacts.\n",
		report.VaultID, stats.Usable, stats.Returned, result.Items, len(result.Contacts))
	fmt.Fprintf(e.Stdout, "New vault file:      %s   (original left unchanged)\n", *out)
	fmt.Fprintf(e.Stdout, "New owner key file:  %s\n", *ownerPath)
	fmt.Fprintln(e.Stdout, "Delete the one-time recovery key file now. Your contacts' shares are unchanged and still valid.")
	fmt.Fprintln(e.Stdout, "If the old owner key file may have been stolen rather than lost, treat the stored secrets as exposed and rotate them: recovery does not change the vault secret.")
	return nil
}

// requireItem opens the vault read-only to check that the item exists, so a confirmation is never
// asked about nothing, and returns the owner keys for the change.
func requireItem(e env, vaultPath, keyPath, name string, accept bool) (*crypto.OwnerKeys, error) {
	owner, err := loadOwner(e, keyPath)
	if err != nil {
		return nil, err
	}
	data, err := storage.File{Path: vaultPath}.Read()
	if err != nil {
		return nil, err
	}
	v, err := vault.Parse(data)
	if err != nil {
		return nil, err
	}
	if err := e.track(vaultPath, v, accept); err != nil {
		return nil, err
	}
	u, err := vault.Open(v, owner)
	if err != nil {
		return nil, err
	}
	defer u.Close()
	if err := rejectItemLayout(u); err != nil {
		return nil, err
	}
	if _, err := u.GetItemByName(name); err != nil {
		return nil, err
	}
	return owner, nil
}

func runRemove(e env, args []string) error {
	fs := newFlags(e, "remove")
	vaultArg, keyArg := vaultFlags(fs)
	yes := fs.Bool("y", false, "do not ask for confirmation")
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(e.Stderr, "remove needs NAME")
		return errUsage
	}
	vaultPath, keyPath, err := resolvePaths(e, *vaultArg, *keyArg)
	if err != nil {
		return err
	}
	name := fs.Arg(0)
	owner, err := requireItem(e, vaultPath, keyPath, name, *accept)
	if err != nil {
		return err
	}
	if !*yes {
		ok, err := e.Confirm(fmt.Sprintf("Remove %q from %s? It cannot be brought back except from an older copy of the vault.", name, vaultPath))
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("not removed: the answer was not yes")
		}
	}
	var events int
	err = updateTracked(e, vaultPath, *accept, func(v *vault.Vault) ([]byte, *vault.Vault, error) {
		u, err := vault.Open(v, owner)
		if err != nil {
			return nil, nil, err
		}
		defer u.Close()
		if err := rejectItemLayout(u); err != nil {
			return nil, nil, err
		}
		if err := u.RemoveItem(owner, e.Now().Unix(), name); err != nil {
			return nil, nil, err
		}
		events = len(u.Vault.Audit)
		data, err := u.Vault.Marshal()
		return data, u.Vault, err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Removed %q from %s (audit event %d).\n", name, vaultPath, events-1)
	fmt.Fprintln(e.Stdout, "Older copies of the vault file, such as backups, still contain it. Delete them too if it must be gone.")
	return nil
}

func runRename(e env, args []string) error {
	fs := newFlags(e, "rename")
	vaultArg, keyArg := vaultFlags(fs)
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(e.Stderr, "rename needs OLD and NEW names")
		return errUsage
	}
	vaultPath, keyPath, err := resolvePaths(e, *vaultArg, *keyArg)
	if err != nil {
		return err
	}
	oldName, newName := fs.Arg(0), fs.Arg(1)
	owner, err := loadOwner(e, keyPath)
	if err != nil {
		return err
	}
	var events int
	err = updateTracked(e, vaultPath, *accept, func(v *vault.Vault) ([]byte, *vault.Vault, error) {
		u, err := vault.Open(v, owner)
		if err != nil {
			return nil, nil, err
		}
		defer u.Close()
		if err := rejectItemLayout(u); err != nil {
			return nil, nil, err
		}
		if err := u.RenameItem(owner, e.Now().Unix(), oldName, newName); err != nil {
			return nil, nil, err
		}
		events = len(u.Vault.Audit)
		data, err := u.Vault.Marshal()
		return data, u.Vault, err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Renamed %q to %q in %s (audit event %d).\n", oldName, newName, vaultPath, events-1)
	return nil
}

func runRotate(e env, args []string) error {
	fs := newFlags(e, "rotate")
	vaultArg, keyArg := vaultFlags(fs)
	k := fs.Int("t", 0, "new threshold (default: keep the current threshold)")
	yes := fs.Bool("y", false, "do not ask for confirmation")
	accept := acceptFlag(fs)
	var removed repeatedFlag
	fs.Var(&removed, "remove", "contact label to revoke (repeat for each)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, "rotate does not take positional arguments")
		return errUsage
	}
	vaultPath, keyPath, err := resolvePaths(e, *vaultArg, *keyArg)
	if err != nil {
		return err
	}
	owner, err := loadOwner(e, keyPath)
	if err != nil {
		return err
	}

	// Verify that every named contact exists and report the exact effect before asking.
	data, err := storage.File{Path: vaultPath}.Read()
	if err != nil {
		return err
	}
	v, err := vault.Parse(data)
	if err != nil {
		return err
	}
	if err := e.track(vaultPath, v, *accept); err != nil {
		return err
	}
	u, err := vault.Open(v, owner)
	if err != nil {
		return err
	}
	remaining := len(u.Contents.Contacts) - len(removed)
	u.Close()
	if remaining < 2 {
		return fmt.Errorf("rotate needs at least 2 remaining contacts (got %d)", remaining)
	}

	names := "all contacts"
	if len(removed) > 0 {
		names = strings.Join(removed, ", ")
	}
	if !*yes {
		ok, err := e.Confirm(fmt.Sprintf("Rotate %s: revoke %s and replace every share? Any copy of the old vault file remains usable by the old shares.", vaultPath, names))
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("not rotated: the answer was not yes")
		}
	}

	var rec vault.Recovery
	err = updateTracked(e, vaultPath, *accept, func(v *vault.Vault) ([]byte, *vault.Vault, error) {
		u, err := vault.Open(v, owner)
		if err != nil {
			return nil, nil, err
		}
		defer u.Close()
		if err := u.Rotate(owner, e.Now().Unix(), *k, []string(removed)); err != nil {
			return nil, nil, err
		}
		rec = u.Vault.Recovery
		data, err := u.Vault.Marshal()
		return data, u.Vault, err
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Rotated the vault secret in %s. It now uses share set %d with %d of %d remaining contacts.\n",
		vaultPath, rec.ShareSet, rec.Threshold, rec.Total)
	fmt.Fprintln(e.Stdout, "Old shares and old vault files no longer open this new vault.")
	fmt.Fprintln(e.Stdout, "Any content copied from an old vault file before rotation remains exposed: rotation protects only the new file.")
	return nil
}

func runContacts(e env, args []string) error {
	fs := newFlags(e, "contacts")
	vaultArg, keyArg := vaultFlags(fs)
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	vaultPath, keyPath, err := resolvePaths(e, *vaultArg, *keyArg)
	if err != nil {
		return err
	}
	session, err := openAppReadOnly(e, vaultPath, keyPath, *accept)
	if err != nil {
		return err
	}
	defer session.Close()
	policy := app.Policy(session.Policy())
	fmt.Fprintf(e.Stdout, "%d of %d contacts recover this vault (share set %d):\n", policy.Threshold, policy.Total, policy.ShareSet)
	for _, c := range session.Contacts() {
		fmt.Fprintf(e.Stdout, "  %2d  %-16s %s\n", c.Index, c.Label, fingerprintText(c.Fingerprint))
	}
	return nil
}

func runAddContact(e env, args []string) error {
	fs := newFlags(e, "add-contact")
	vaultArg, keyArg := vaultFlags(fs)
	contact := fs.String("contact", "", "the new contact as NAME=PUBLIC_KEY_FILE (required)")
	k := fs.Int("t", 0, "new threshold (default: keep the current one)")
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	name, path, ok := strings.Cut(*contact, "=")
	if !ok || name == "" || path == "" || fs.NArg() != 0 || *k < 0 {
		fmt.Fprintln(e.Stderr, "add-contact needs -contact NAME=PUBLIC_KEY_FILE")
		return errUsage
	}
	vaultPath, keyPath, err := resolvePaths(e, *vaultArg, *keyArg)
	if err != nil {
		return err
	}
	pub, err := readPublicKey(path)
	if err != nil {
		return err
	}
	keyFile, pass, err := readOwnerKeyPass(e, keyPath)
	if err != nil {
		return err
	}
	defer clear(pass)
	text, _ := crypto.Bytes(pub).MarshalText()
	var policy app.Policy
	var added app.ContactInfo
	err = updateTrackedData(e, vaultPath, *accept, func(data []byte) ([]byte, error) {
		session, err := app.Unlock(data, keyFile, pass)
		if err != nil {
			return nil, err
		}
		defer session.Close()
		updated, contact, err := session.AddContact(app.NewContact{Label: name, PublicKey: string(text)}, *k, e.Now().Unix())
		if err != nil {
			return nil, err
		}
		added = contact
		policy = session.Policy()
		return updated, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Added %s as contact %d. Now %d of %d contacts recover this vault (share set %d).\n", name, added.Index, policy.Threshold, policy.Total, policy.ShareSet)
	fmt.Fprintf(e.Stdout, "Confirm this fingerprint with %s over a channel you trust: %s\n", name, fingerprintText(added.Fingerprint))
	fmt.Fprintln(e.Stdout, "Every contact's share was reissued. Keep only the updated vault file: contacts need it (or a copy from you) to help recover.")
	fmt.Fprintln(e.Stdout, "Older copies of the vault, with the old shares, still recover it; adding a contact does not revoke anyone.")
	return nil
}
