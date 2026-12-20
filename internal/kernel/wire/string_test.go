package wire

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// DW-1.4: no format verb prints a RegisterRequest's auth key, every other
// field still shows, and JSON still carries the key.
func TestP5_DW_1_4_RegisterRequestRedacts(t *testing.T) {
	disco := keys.DiscoPublicFromRaw32([32]byte{3})
	// Positional, so a new field fails to compile here until String and
	// this test are updated.
	r := RegisterRequest{nodeKey(1), disco, "lnauth-x", "host-a", nodeKey(2)}
	type embeds struct {
		RegisterRequest
		Extra int
	}
	for _, out := range []string{
		fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%s", r), fmt.Sprintf("%#v", r),
		fmt.Sprintf("%+v", &r), fmt.Sprintf("%+v", embeds{r, 7}), fmt.Sprintf("%v", []RegisterRequest{r}),
	} {
		if strings.Contains(out, "lnauth-x") {
			t.Fatalf("formatted request leaks the auth key: %s", out)
		}
		for _, want := range []string{"auth_key:[redacted]", nodeKey(1).String(), disco.String(), `"host-a"`, "old_node_key:" + nodeKey(2).String()} {
			if !strings.Contains(out, want) {
				t.Errorf("%s does not contain %s", out, want)
			}
		}
	}
	if got := fmt.Sprintf("%#v", r); !strings.HasPrefix(got, "wire.RegisterRequest{") {
		t.Errorf("%%#v = %s", got)
	}
	if got := fmt.Sprint(RegisterRequest{NodeKey: nodeKey(1)}); !strings.Contains(got, "auth_key: hostname") {
		t.Errorf("no auth key should print an empty auth_key: %s", got)
	}

	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"auth_key":"lnauth-x"`) {
		t.Fatalf("JSON lost the auth key: %s", b)
	}
	var back RegisterRequest
	if err := json.Unmarshal(b, &back); err != nil || back != r {
		t.Fatalf("JSON round trip differs (err %v)", err)
	}
}
