package osjournal

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

// Entry is one piece of installed OS state.
type Entry struct {
	Kind   string       `json:"kind"`            // what it is, in the owner's terms ("route", "addr")
	Dev    string       `json:"dev"`             // the interface it is on
	Prefix netip.Prefix `json:"prefix,omitzero"` // the address or route
	Dst    netip.Prefix `json:"dst,omitzero"`    // a second prefix (osrouter: a MASQUERADE rule's destination)
	Path   string       `json:"path,omitempty"`  // the file it is (dns: resolver files, resolv.conf)
	Value  string       `json:"value,omitempty"` // what to restore (osrouter: a sysctl's value before lochness changed it)
}

// Journal is one owner's record.
type Journal struct{ path string }

// Open returns owner's journal in the state directory dir. Nothing is
// read or written until Load or Save.
func Open(dir, owner string) *Journal {
	return &Journal{path: filepath.Join(dir, "os-state-"+owner+".json")}
}

// Path is the journal's file.
func (j *Journal) Path() string { return j.path }

type file struct {
	V       int     `json:"v"`
	Entries []Entry `json:"entries"`
}

// Load returns the entries recorded (none for a missing file).
func (j *Journal) Load() ([]Entry, error) {
	data, err := atomicfs.Read(j.path, 0o600)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("osjournal: %w", err)
	}
	var f file
	if err := strictjson.Decode(data, &f); err != nil {
		return nil, fmt.Errorf("osjournal: %s is corrupt: %w", j.path, err)
	}
	if f.V != 1 {
		return nil, fmt.Errorf("osjournal: %s has version %d, want 1", j.path, f.V)
	}
	return f.Entries, nil
}

// Save records entries, replacing the file atomically; no entries removes
// the file.
func (j *Journal) Save(entries []Entry) error {
	if len(entries) == 0 {
		if err := os.Remove(j.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("osjournal: %w", err)
		}
		return nil
	}
	data, _ := json.Marshal(file{V: 1, Entries: entries}) // drop: strings and prefixes always marshal
	if err := atomicfs.Replace(j.path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("osjournal: %w", err)
	}
	return nil
}
