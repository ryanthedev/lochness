package storetest

import (
	"slices"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// The counter starts at start: the first byte is start+1, it continues
// across Reads, and it wraps at 255.
func TestP5_DW_3_4_SeqRandStartsAfterStart(t *testing.T) {
	for _, tc := range []struct {
		start byte
		want  []byte
	}{
		{0, []byte{1, 2, 3, 4, 5}},
		{100, []byte{101, 102, 103, 104, 105}},
		{253, []byte{254, 255, 0, 1, 2}},
	} {
		r := NewSeqRand(tc.start)
		a, b := make([]byte, 2), make([]byte, 3)
		if n, err := r.Read(a); n != 2 || err != nil {
			t.Fatalf("Read = %d, %v", n, err)
		}
		if n, err := r.Read(b); n != 3 || err != nil {
			t.Fatalf("Read = %d, %v", n, err)
		}
		if got := append(a, b...); !slices.Equal(got, tc.want) {
			t.Fatalf("NewSeqRand(%d) yields %v, want %v", tc.start, got, tc.want)
		}
	}
}

func TestP5_DW_3_4_SeqRandConcurrent(t *testing.T) {
	r := NewSeqRand(0)
	var wg sync.WaitGroup
	seen := make([][]byte, 50)
	for i := range seen {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seen[i] = make([]byte, 1)
			r.Read(seen[i])
		}()
	}
	wg.Wait()
	got := map[byte]bool{}
	for _, b := range seen {
		got[b[0]] = true
	}
	if len(got) != len(seen) {
		t.Fatalf("%d concurrent reads gave %d distinct bytes", len(seen), len(got))
	}
}

// The two-byte form is the old one-byte form ({type, i}) below 256, and
// keeps keys distinct above it.
func TestP5_DW_3_4_KeysTwoByteForm(t *testing.T) {
	for _, i := range []int{0, 1, 9, 255} {
		if MachineKey(i) != keys.MachinePublicFromRaw32([32]byte{1, byte(i)}) ||
			NodeKey(i) != keys.NodePublicFromRaw32([32]byte{2, byte(i)}) ||
			DiscoKey(i) != keys.DiscoPublicFromRaw32([32]byte{3, byte(i)}) {
			t.Fatalf("keys(%d) differ from the one-byte form", i)
		}
	}
	if MachineKey(256) != keys.MachinePublicFromRaw32([32]byte{1, 0, 1}) ||
		NodeKey(513) != keys.NodePublicFromRaw32([32]byte{2, 1, 2}) ||
		DiscoKey(256) != keys.DiscoPublicFromRaw32([32]byte{3, 0, 1}) {
		t.Fatal("keys above 255 do not carry the second byte")
	}
	if MachineKey(256) == MachineKey(0) || NodeKey(1) == NodeKey(257) {
		t.Fatal("keys collide across 256")
	}
}
