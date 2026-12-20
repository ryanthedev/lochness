package tskey

import (
	"testing"

	"tailscale.com/types/key"
)

// Each conversion must preserve the key bytes in both directions; the text
// forms of the two representations must also agree, which pins the kernel
// prefixes to tailscale.com's.
func TestNodeBothWays(t *testing.T) {
	ts := key.NewNode().Public()
	k := FromNode(ts)
	if k.String() != ts.String() {
		t.Fatalf("text forms differ: %s vs %s", k, ts)
	}
	if ToNode(k) != ts {
		t.Fatal("ToNode(FromNode(k)) != k")
	}
}

func TestMachineBothWays(t *testing.T) {
	ts := key.NewMachine().Public()
	k := FromMachine(ts)
	if k.String() != ts.String() {
		t.Fatalf("text forms differ: %s vs %s", k, ts)
	}
	if ToMachine(k) != ts {
		t.Fatal("ToMachine(FromMachine(k)) != k")
	}
}

func TestDiscoBothWays(t *testing.T) {
	ts := key.NewDisco().Public()
	k := FromDisco(ts)
	if k.String() != ts.String() {
		t.Fatalf("text forms differ: %s vs %s", k, ts)
	}
	if ToDisco(k) != ts {
		t.Fatal("ToDisco(FromDisco(k)) != k")
	}
}

func TestZeroKeys(t *testing.T) {
	if !FromNode(key.NodePublic{}).IsZero() || !FromMachine(key.MachinePublic{}).IsZero() || !FromDisco(key.DiscoPublic{}).IsZero() {
		t.Fatal("zero tailscale keys do not convert to zero kernel keys")
	}
	var zeroNode, zeroMachine, zeroDisco = FromNode(key.NodePublic{}), FromMachine(key.MachinePublic{}), FromDisco(key.DiscoPublic{})
	if !ToNode(zeroNode).IsZero() || !ToMachine(zeroMachine).IsZero() || !ToDisco(zeroDisco).IsZero() {
		t.Fatal("zero kernel keys do not convert to zero tailscale keys")
	}
}
