package vault

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/appexuk/foreversafe/internal/crypto"
)

// Item kinds.
const (
	KindPassword = "password"
	KindNote     = "note"
	KindDocument = "document"

	// MaxNameLength bounds an item name in bytes.
	MaxNameLength = 256
)

// Failures from item operations.
var (
	ErrInvalidItem  = errors.New("vault: invalid item")
	ErrItemExists   = errors.New("vault: an item with that name already exists")
	ErrItemNotFound = errors.New("vault: no item with that name")
)

// ItemInput describes an item to store. For password and note kinds Value is
// UTF-8 text; for documents it is arbitrary bytes.
type ItemInput struct {
	Kind  string
	Name  string
	Value []byte
	MIME  string
}

func invalidItem(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidItem, fmt.Sprintf(format, a...))
}

func validateName(name string) error {
	if name == "" || len(name) > MaxNameLength || !utf8.ValidString(name) {
		return invalidItem("name must be 1-%d bytes of UTF-8", MaxNameLength)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return invalidItem("name must not contain control characters")
		}
	}
	return nil
}

func (in ItemInput) validate() error {
	bad := invalidItem
	switch in.Kind {
	case KindPassword, KindNote, KindDocument:
	default:
		return bad("kind must be %s, %s or %s", KindPassword, KindNote, KindDocument)
	}
	if err := validateName(in.Name); err != nil {
		return err
	}
	if in.Kind != KindDocument && !utf8.Valid(in.Value) {
		return bad("a %s must be valid UTF-8 text; store binary data as a document", in.Kind)
	}
	if len(in.MIME) > 127 || !utf8.ValidString(in.MIME) {
		return bad("mime type is too long or not UTF-8")
	}
	return nil
}

func (in ItemInput) encode() string {
	if in.Kind == KindDocument {
		return base64.RawURLEncoding.EncodeToString(in.Value)
	}
	return string(in.Value)
}

// Data returns the stored bytes of an item.
func (it *Item) Data() ([]byte, error) {
	if it.Kind == KindDocument {
		b, err := base64.RawURLEncoding.Strict().DecodeString(it.Value)
		if err != nil {
			return nil, fmt.Errorf("%w: document %q: %v", ErrFormat, it.Name, err)
		}
		return b, nil
	}
	return []byte(it.Value), nil
}

// Find returns the item with the given name if it is unambiguous.
func (c *Contents) Find(name string) (*Item, bool) {
	var found *Item
	for i := range c.Items {
		if c.Items[i].Name == name {
			if found != nil {
				return nil, false
			}
			found = &c.Items[i]
		}
	}
	return found, found != nil
}

func newItemID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40 // UUID version 4
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// update applies mutate to a copy of the contents, reseals them under a fresh
// nonce and appends a signed event of the given type recording the new content
// hash. mutate may return a function that edits the new vault (for example its
// recovery block) and the event payload. Nothing in u changes unless every step
// succeeds.
func (u *Unlocked) update(owner *crypto.OwnerKeys, now int64, eventType string,
	mutate func(*Contents) (edit func(*Vault), payload []byte, err error)) error {
	v := u.Vault
	if string(owner.Sig.PublicKey().Bytes()) != string(v.Owner.SigPublic) ||
		string(owner.KEM.PublicKey().Bytes()) != string(v.Owner.KEMPublic) {
		return ErrWrongOwner
	}
	if now < 0 {
		return errors.New("vault: negative time")
	}
	next := u.Contents.clone()
	edit, payload, err := mutate(next)
	if err != nil {
		return err
	}
	next.syncItems()
	plain, err := next.marshal()
	if err != nil {
		return err
	}
	defer clear(plain)
	if _, err := parseContents(plain); err != nil {
		return fmt.Errorf("vault: refusing invalid content: %w", err)
	}
	nonce, ciphertext, err := crypto.SealContent(u.Secret, v.ID(), plain)
	if err != nil {
		return err
	}

	nv := *v
	nv.Content = Content{Nonce: nonce, Ciphertext: ciphertext}
	if edit != nil {
		edit(&nv)
	}
	nv.Audit, err = Append(v.Audit, v.ID(), eventType, now, nv.ContentSHA256(), payload, owner.Sig)
	if err != nil {
		return err
	}
	if _, err := nv.Verify(u.Secret); err != nil {
		return fmt.Errorf("vault: refusing to commit a change that does not verify: %w", err)
	}
	if err := next.verifyAuditDetails(nv.Audit); err != nil {
		return fmt.Errorf("vault: refusing invalid audit details: %w", err)
	}
	u.Vault, u.Contents = &nv, next
	return nil
}

// PutItem adds an item, or with replace set overwrites the item of the same
// name, keeping its id and creation time. Every call is one signed audit event.
func (u *Unlocked) PutItem(owner *crypto.OwnerKeys, now int64, in ItemInput, replace bool) (Item, error) {
	if u.Contents.IsCompartmentContent() {
		id := u.Contents.Compartments[0].ID
		if replace {
			var err error
			id, err = u.compartmentForName(in.Name)
			if err != nil && !errors.Is(err, ErrItemNotFound) {
				return Item{}, err
			}
			if errors.Is(err, ErrItemNotFound) {
				id = u.Contents.Compartments[0].ID
			}
		} else if _, err := u.GetItemByName(in.Name); err == nil || errors.Is(err, ErrAmbiguousItem) {
			return Item{}, ErrItemExists
		}
		return u.PutItemIn(owner, now, id, in, replace)
	}
	if err := in.validate(); err != nil {
		return Item{}, err
	}
	var result Item
	err := u.update(owner, now, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		if existing, ok := c.Find(in.Name); ok {
			if !replace {
				return nil, nil, fmt.Errorf("%w: %q", ErrItemExists, in.Name)
			}
			updated := *existing
			updated.Kind, updated.Value, updated.MIME, updated.Modified = in.Kind, in.encode(), in.MIME, now
			c.Items[slices.IndexFunc(c.Items, func(it Item) bool { return it.Name == in.Name })] = updated
			result = updated
			return nil, nil, nil
		}
		id, err := newItemID()
		if err != nil {
			return nil, nil, err
		}
		result = Item{ID: id, Kind: in.Kind, Name: in.Name, Created: now, Modified: now, Value: in.encode(), MIME: in.MIME}
		c.Items = append(c.Items, result)
		return nil, nil, nil
	})
	return result, err
}

// RemoveItem deletes the item with the given name. The contents are resealed without it and one
// signed event records the change; the audit log (which holds no names) shows that something changed.
func (u *Unlocked) RemoveItem(owner *crypto.OwnerKeys, now int64, name string) error {
	if u.Contents.IsCompartmentContent() {
		id, err := u.compartmentForName(name)
		if err != nil {
			return err
		}
		return u.RemoveItemIn(owner, now, id, name)
	}
	return u.update(owner, now, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		i := slices.IndexFunc(c.Items, func(it Item) bool { return it.Name == name })
		if i < 0 {
			return nil, nil, fmt.Errorf("%w: %q", ErrItemNotFound, name)
		}
		c.Items = slices.Delete(c.Items, i, i+1)
		return nil, nil, nil
	})
}

// RenameItem gives an item a new name, keeping its id, value and creation time. It fails if the
// new name is taken or the same as the old one.
func (u *Unlocked) RenameItem(owner *crypto.OwnerKeys, now int64, oldName, newName string) error {
	if u.Contents.IsCompartmentContent() {
		if oldName == newName {
			return invalidItem("the new name is the same as the old one")
		}
		id, err := u.compartmentForName(oldName)
		if err != nil {
			return err
		}
		if _, err := u.GetItemByName(newName); err == nil || errors.Is(err, ErrAmbiguousItem) {
			return ErrItemExists
		}
		return u.RenameItemIn(owner, now, id, oldName, newName)
	}
	if err := validateName(newName); err != nil {
		return err
	}
	return u.update(owner, now, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		i := slices.IndexFunc(c.Items, func(it Item) bool { return it.Name == oldName })
		if i < 0 {
			return nil, nil, fmt.Errorf("%w: %q", ErrItemNotFound, oldName)
		}
		if oldName == newName {
			return nil, nil, invalidItem("the new name is the same as the old one")
		}
		if _, taken := c.Find(newName); taken {
			return nil, nil, fmt.Errorf("%w: %q", ErrItemExists, newName)
		}
		c.Items[i].Name, c.Items[i].Modified = newName, now
		return nil, nil, nil
	})
}
