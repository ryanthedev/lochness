package core

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// DW-1.4: no format verb prints Prefs' auth key, and every other field
// still shows.
func TestP5_DW_1_4_PrefsRedacts(t *testing.T) {
	server := keys.MachinePublicFromRaw32([32]byte{5})
	// Positional, so a new field fails to compile here until String and
	// this test are updated.
	on := true
	exit := "gw"
	p := Prefs{"http://ctl.example:8080", server, "lnauth-x", "host-a", true, []byte("PEM-TEXT"), false, []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}, &on, nil,
		nil, &exit, &on, &on, []string{"alice"}, &on, nil}
	type embeds struct {
		Prefs
		Extra int
	}
	for _, out := range []string{
		fmt.Sprintf("%v", p), fmt.Sprintf("%+v", p), fmt.Sprintf("%s", p), fmt.Sprintf("%#v", p),
		fmt.Sprintf("%+v", &p), fmt.Sprintf("%+v", embeds{p, 7}),
	} {
		if strings.Contains(out, "lnauth-x") || strings.Contains(out, "PEM-TEXT") {
			t.Fatalf("formatted prefs leak the auth key: %s", out)
		}
		for _, want := range []string{"AuthKey:[redacted]", `ServerURL:"http://ctl.example:8080"`, server.String(), `Hostname:"host-a"`, "ForceReauth:true", "TLSCA:8 bytes",
			"AdvertiseRoutes:[10.0.1.0/24] AcceptRoutes:true SNATSubnetRoutes:stored", `AdvertiseExitNode:stored ExitNode:"gw" ExitNodeAllowLAN:true`,
			"SSH:true SSHUsers:[alice] SSHAllowRoot:true SSHAllowSFTP:stored"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s does not contain %s", out, want)
			}
		}
	}
	if got := fmt.Sprintf("%#v", p); !strings.HasPrefix(got, "core.Prefs{") {
		t.Errorf("%%#v = %s", got)
	}
	if got := fmt.Sprint(Prefs{}); !strings.Contains(got, "AuthKey: Hostname") || !strings.Contains(got, "TLSCA:none") {
		t.Errorf("no auth key should print an empty AuthKey: %s", got)
	}
	if got := fmt.Sprint(Prefs{SystemRoots: true}); !strings.Contains(got, "TLSCA:system ") {
		t.Errorf("SystemRoots: %s", got)
	}
	if got := fmt.Sprint(Prefs{SystemRoots: true, TLSCA: []byte("PEM")}); !strings.Contains(got, "TLSCA:system+3 bytes ") {
		t.Errorf("SystemRoots with a CA: %s", got)
	}
}

// No format verb prints user info of the server URL, even one that is no
// valid URL; the rest of it still shows.
func TestPrefsRedactsServerURLUserinfo(t *testing.T) {
	p := Prefs{ServerURL: "http://admin:hunter2/x@ctl.example:8080"}
	for _, out := range []string{fmt.Sprintf("%v", p), fmt.Sprintf("%+v", p), fmt.Sprintf("%#v", p), fmt.Sprintf("%+v", &p)} {
		if strings.Contains(out, "admin") || strings.Contains(out, "hunter2") || strings.Contains(out, "/x") {
			t.Errorf("formatted prefs leak user info: %s", out)
		}
		if !strings.Contains(out, `ServerURL:"http://[redacted]@ctl.example:8080"`) {
			t.Errorf("%s does not show the redacted server URL", out)
		}
	}
}
