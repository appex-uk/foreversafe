package hosted

import (
	"errors"
	"sync"
)

type ChangeEntry struct {
	ChangeSeq int64
	ObjectID  string
	Version   int
	Kind      string
	EventHash string
	Size      int
}

type ChangePage struct {
	Entries       []ChangeEntry
	NextCursor    int64
	HeadChangeSeq int64
	RestoreEpoch  int64
	HasMore       bool
}

type compartmentFeed struct {
	changeSeq         int64
	restoreEpoch      int64
	restoreEpochSeen  int64
	generation        uint32
	restoreFence      bool
	resealedRemaining int
	entries           []ChangeEntry
}

type ChangeFeed struct {
	mu           sync.RWMutex
	compartments map[string]*compartmentFeed
	globalEpoch  int64
}

func NewChangeFeed() *ChangeFeed {
	return &ChangeFeed{compartments: map[string]*compartmentFeed{}, globalEpoch: 1}
}

func compartmentKey(vaultID, compartmentID string) string {
	return vaultID + "/" + compartmentID
}

func (f *ChangeFeed) CreateCompartment(vaultID, compartmentID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := compartmentKey(vaultID, compartmentID)
	if _, exists := f.compartments[key]; !exists {
		f.compartments[key] = &compartmentFeed{
			restoreEpoch: f.globalEpoch, restoreEpochSeen: f.globalEpoch, generation: 1,
		}
	}
}

func (f *ChangeFeed) SetGeneration(vaultID, compartmentID string, generation uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.compartments[compartmentKey(vaultID, compartmentID)]; ok {
		c.generation = generation
	}
}

func (f *ChangeFeed) Append(vaultID, compartmentID, objectID string, version int) (ChangeEntry, error) {
	return f.AppendAtGeneration(vaultID, compartmentID, objectID, version, f.generation(vaultID, compartmentID))
}

func (f *ChangeFeed) generation(vaultID, compartmentID string) uint32 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if c, ok := f.compartments[compartmentKey(vaultID, compartmentID)]; ok {
		return c.generation
	}
	return 1
}

func (f *ChangeFeed) AppendAtGeneration(vaultID, compartmentID, objectID string, version int, generation uint32) (ChangeEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.compartments[compartmentKey(vaultID, compartmentID)]
	if !ok {
		return ChangeEntry{}, ErrNotFound
	}
	if c.restoreFence {
		return ChangeEntry{}, ErrRestoreFence
	}
	if generation != c.generation {
		return ChangeEntry{}, ErrStalePolicy
	}
	c.changeSeq++
	entry := ChangeEntry{ChangeSeq: c.changeSeq, ObjectID: objectID, Version: version, Kind: "item"}
	c.entries = append(c.entries, entry)
	return entry, nil
}

func (f *ChangeFeed) List(vaultID, compartmentID string, after int64, size int, epoch int64) (ChangePage, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	c, ok := f.compartments[compartmentKey(vaultID, compartmentID)]
	if !ok {
		return ChangePage{}, ErrNotFound
	}
	if epoch != c.restoreEpoch {
		if epoch != 0 || c.restoreEpochSeen != c.restoreEpoch {
			return ChangePage{}, ErrEpochChanged
		}
	}
	if size <= 0 {
		size = 100
	}
	if size > 1000 {
		size = 1000
	}
	page := ChangePage{
		Entries: []ChangeEntry{}, NextCursor: after,
		HeadChangeSeq: c.changeSeq, RestoreEpoch: c.restoreEpoch,
	}
	for _, entry := range c.entries {
		if entry.ChangeSeq <= after {
			continue
		}
		page.Entries = append(page.Entries, entry)
		if len(page.Entries) == size {
			break
		}
	}
	if len(page.Entries) != 0 {
		page.NextCursor = page.Entries[len(page.Entries)-1].ChangeSeq
	}
	if int(page.NextCursor) < len(c.entries) {
		page.HasMore = true
	}
	return page, nil
}

func (f *ChangeFeed) Restore(vaultID, compartmentID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := compartmentKey(vaultID, compartmentID)
	c, ok := f.compartments[key]
	if !ok {
		c = &compartmentFeed{}
		f.compartments[key] = c
	}
	f.globalEpoch++
	c.restoreEpoch = f.globalEpoch
	c.restoreEpochSeen = c.restoreEpoch
	c.restoreFence = true
	c.changeSeq = 0
	c.entries = nil
}

func (f *ChangeFeed) Repair(vaultID, compartmentID string, auditedRemovalSeq int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.compartments[compartmentKey(vaultID, compartmentID)]
	if !ok {
		return ErrNotFound
	}
	if auditedRemovalSeq < 0 {
		return errors.New("hosted: invalid audited removal sequence")
	}
	c.restoreFence = false
	c.resealedRemaining = 0
	return nil
}

func (f *ChangeFeed) RestoreEpoch() int64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.globalEpoch
}
