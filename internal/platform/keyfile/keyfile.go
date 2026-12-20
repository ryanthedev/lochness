package keyfile

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

// Key-file types. They are stored in the envelope because machine and node
// private keys share the "privkey:" text prefix.
const (
	typeMachine = "machine"
	typeNode    = "node"
	version     = 1
)

// envelope is the on-disk form of a key file.
type envelope struct {
	V    int    `json:"v"`
	Type string `json:"type"`
	Key  string `json:"key"`
}

// LoadOrCreateMachine returns the machine private key stored at path,
// creating the file (mode 0600) with a fresh key if it does not exist.
// Concurrent first calls agree on one key. An existing file that is
// corrupt, holds another key type, or is readable by others is refused and
// never replaced.
func LoadOrCreateMachine(path string) (key.MachinePrivate, error) {
	var k key.MachinePrivate
	if err := loadOrCreate(path, typeMachine, func() encoding.TextMarshaler { return key.NewMachine() }, &k); err != nil {
		return key.MachinePrivate{}, err // k may hold a partial parse
	}
	return k, nil
}

// LoadOrCreateNode is LoadOrCreateMachine for node keys.
func LoadOrCreateNode(path string) (key.NodePrivate, error) {
	var k key.NodePrivate
	if err := loadOrCreate(path, typeNode, func() encoding.TextMarshaler { return key.NewNode() }, &k); err != nil {
		return key.NodePrivate{}, err // k may hold a partial parse
	}
	return k, nil
}

// LoadNode returns the node private key stored at path, without creating
// one: a missing file is an error matching fs.ErrNotExist. A file that is
// corrupt, holds another key type or is readable by others is refused.
func LoadNode(path string) (key.NodePrivate, error) {
	data, err := atomicfs.Read(path, 0o600)
	if err != nil {
		return key.NodePrivate{}, fmt.Errorf("keyfile: %w", err)
	}
	var k key.NodePrivate
	if err := decode(path, typeNode, data, &k); err != nil {
		return key.NodePrivate{}, err
	}
	return k, nil
}

// CreateNode stores a fresh node key at path (mode 0600) and returns it,
// refusing (fs.ErrExist) when the file exists already.
func CreateNode(path string) (key.NodePrivate, error) {
	k := key.NewNode()
	data := envelopeOf(typeNode, k)
	winner, err := atomicfs.CreateExclusive(path, data, 0o600)
	if err != nil {
		return key.NodePrivate{}, fmt.Errorf("keyfile: %w", err)
	}
	if !bytes.Equal(winner, data) {
		return key.NodePrivate{}, fmt.Errorf("keyfile: %s: %w", path, fs.ErrExist)
	}
	return k, nil
}

// ReplaceNode atomically replaces the node key at path with k (mode
// 0600): a crash leaves the old key or the new one, never a mix.
func ReplaceNode(path string, k key.NodePrivate) error {
	if err := atomicfs.Replace(path, envelopeOf(typeNode, k), 0o600); err != nil {
		return fmt.Errorf("keyfile: %w", err)
	}
	return nil
}

// envelopeOf is k's key-file bytes.
func envelopeOf(typ string, k encoding.TextMarshaler) []byte {
	// Neither MarshalText of a tailscale private key nor json.Marshal of a
	// struct of strings and an int can fail.
	text, _ := k.MarshalText()                                                 // drop: a key always marshals as text
	env, _ := json.Marshal(envelope{V: version, Type: typ, Key: string(text)}) // drop: an int and two strings always marshal
	return append(env, '\n')
}

// loadOrCreate decodes the key stored at path into out. Only when no file
// exists does it call fresh and offer that key in a new file; it then
// decodes whichever key ends up there (the winner's, if another creator
// was first). A key that is never written is therefore never generated.
func loadOrCreate(path, typ string, fresh func() encoding.TextMarshaler, out privateKey) error {
	data, err := atomicfs.Read(path, 0o600)
	if errors.Is(err, fs.ErrNotExist) {
		data, err = atomicfs.CreateExclusive(path, envelopeOf(typ, fresh()), 0o600)
	}
	if err != nil {
		return fmt.Errorf("keyfile: %w", err)
	}
	return decode(path, typ, data, out)
}

// privateKey is what a decoded key must support: *key.MachinePrivate and
// *key.NodePrivate.
type privateKey interface {
	encoding.TextUnmarshaler
	IsZero() bool
}

// decode parses a key file. Errors never echo the file's contents, which
// hold a private key.
func decode(path, typ string, data []byte, out privateKey) error {
	refuse := func(why string) error {
		return fmt.Errorf("keyfile: %s: %s; refusing to replace it (move it aside to generate a new %s key)", path, why, typ)
	}
	var env envelope
	if err := strictjson.Decode(data, &env); errors.Is(err, strictjson.ErrTrailing) {
		return refuse("corrupt key file (data after the envelope)")
	} else if err != nil { // never wrapped: a syntax error can quote a key byte
		return refuse("corrupt key file (not a lochness key envelope)")
	}
	if env.V != version {
		return refuse(fmt.Sprintf("unsupported key file version %d", env.V))
	}
	if env.Type != typ {
		found := "an unknown type of" // never echo unrecognised file content
		if env.Type == typeMachine || env.Type == typeNode {
			found = "a " + env.Type
		}
		return refuse(fmt.Sprintf("holds %s key, not a %s key", found, typ))
	}
	if err := out.UnmarshalText([]byte(env.Key)); err != nil || out.IsZero() {
		return refuse("corrupt key file (bad key encoding)")
	}
	return nil
}
