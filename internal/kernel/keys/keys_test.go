package keys

import (
	"encoding/json"
	"strings"
	"testing"
)

func raw(b byte) [32]byte {
	var r [32]byte
	for i := range r {
		r[i] = b + byte(i)
	}
	return r
}

// textKey is the method set every public key type shares.
type textKey interface {
	String() string
	MarshalText() ([]byte, error)
	IsZero() bool
}

func TestRoundTripText(t *testing.T) {
	r := raw(0xa0)
	cases := []struct {
		name   string
		key    textKey
		prefix string
		parse  func([]byte) (textKey, error)
	}{
		{"node", NodePublicFromRaw32(r), "nodekey:", func(b []byte) (textKey, error) {
			var k NodePublic
			err := k.UnmarshalText(b)
			return k, err
		}},
		{"machine", MachinePublicFromRaw32(r), "mkey:", func(b []byte) (textKey, error) {
			var k MachinePublic
			err := k.UnmarshalText(b)
			return k, err
		}},
		{"disco", DiscoPublicFromRaw32(r), "discokey:", func(b []byte) (textKey, error) {
			var k DiscoPublic
			err := k.UnmarshalText(b)
			return k, err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text, err := c.key.MarshalText()
			if err != nil {
				t.Fatal(err)
			}
			want := c.prefix + "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
			if string(text) != want || c.key.String() != want {
				t.Fatalf("text = %q, String = %q, want %q", text, c.key.String(), want)
			}
			got, err := c.parse(text)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.key {
				t.Fatalf("round trip = %v, want %v", got, c.key)
			}
			if c.key.IsZero() {
				t.Fatal("non-zero key reports IsZero")
			}
			// Upper-case hex is accepted, as in tailscale.com/types/key.
			if got, err := c.parse([]byte(c.prefix + strings.ToUpper(want[len(c.prefix):]))); err != nil || got != c.key {
				t.Fatalf("upper-case parse = %v, %v", got, err)
			}
		})
	}
}

func TestRaw32(t *testing.T) {
	r := raw(1)
	if NodePublicFromRaw32(r).Raw32() != r || MachinePublicFromRaw32(r).Raw32() != r || DiscoPublicFromRaw32(r).Raw32() != r {
		t.Fatal("Raw32 does not return the constructor bytes")
	}
}

func TestZeroKey(t *testing.T) {
	var n NodePublic
	var m MachinePublic
	var d DiscoPublic
	if !n.IsZero() || !m.IsZero() || !d.IsZero() {
		t.Fatal("zero value is not IsZero")
	}
	text, _ := n.MarshalText()
	if string(text) != "nodekey:"+strings.Repeat("0", 64) {
		t.Fatalf("zero node key text = %q", text)
	}
	var back NodePublic = NodePublicFromRaw32(raw(9))
	if err := back.UnmarshalText(text); err != nil || !back.IsZero() {
		t.Fatalf("zero key does not round-trip: %v %v", back, err)
	}
}

func TestUnmarshalRejects(t *testing.T) {
	good := MachinePublicFromRaw32(raw(7))
	goodText := good.String()
	cases := map[string]string{
		"empty":          "",
		"short":          "mk",
		"other type":     NodePublicFromRaw32(raw(7)).String(),
		"no prefix":      goodText[len("mkey:"):],
		"too short":      goodText[:len(goodText)-2],
		"too long":       goodText + "00",
		"bad hex":        "mkey:" + strings.Repeat("zz", 32),
		"private prefix": "privkey:" + goodText[len("mkey:"):],
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			k := good
			err := k.UnmarshalText([]byte(in))
			if err == nil {
				t.Fatalf("UnmarshalText(%q) succeeded", in)
			}
			if k != good {
				t.Fatal("failed UnmarshalText modified the key")
			}
			if len(in) > 10 && strings.Contains(err.Error(), in[len(in)-10:]) {
				t.Fatalf("error echoes input: %v", err)
			}
		})
	}
	var n NodePublic
	if err := n.UnmarshalText([]byte(goodText)); err == nil {
		t.Fatal("node key accepted mkey: text")
	}
	var d DiscoPublic
	if err := d.UnmarshalText([]byte(goodText)); err == nil {
		t.Fatal("disco key accepted mkey: text")
	}
}

func TestJSONAndComparable(t *testing.T) {
	type msg struct {
		Node    NodePublic
		Machine MachinePublic
		Disco   DiscoPublic
	}
	in := msg{NodePublicFromRaw32(raw(1)), MachinePublicFromRaw32(raw(2)), DiscoPublicFromRaw32(raw(3))}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"Node":"nodekey:`) {
		t.Fatalf("json = %s", b)
	}
	var out msg
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("json round trip = %+v, want %+v", out, in)
	}
	set := map[NodePublic]bool{in.Node: true}
	if !set[NodePublicFromRaw32(raw(1))] || set[NodePublicFromRaw32(raw(2))] {
		t.Fatal("NodePublic does not behave as a map key")
	}
}
