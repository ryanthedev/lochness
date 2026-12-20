package localapi

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// DW-1.4: no format verb prints an UpRequest's auth key, every other field
// still shows, and JSON still carries the key.
func TestP5_DW_1_4_UpRequestRedacts(t *testing.T) {
	server := keys.MachinePublicFromRaw32([32]byte{5})
	// Positional, so a new field fails to compile here until String and
	// this test are updated.
	no, exit := false, "gw"
	r := UpRequest{"http://ctl.example:8080", server, "lnauth-x", "host-a", true, []byte("PEM-TEXT"), false,
		[]netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}, nil, &no, &no, &exit, nil, &no, []string{"alice", "bob"}, nil, &no}
	type embeds struct {
		UpRequest
		Extra int
	}
	for _, out := range []string{
		fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%s", r), fmt.Sprintf("%#v", r),
		fmt.Sprintf("%+v", &r), fmt.Sprintf("%+v", embeds{r, 7}),
	} {
		if strings.Contains(out, "lnauth-x") || strings.Contains(out, "PEM-TEXT") {
			t.Fatalf("formatted request leaks the auth key or the CA text: %s", out)
		}
		for _, want := range []string{"auth_key:[redacted]", `"http://ctl.example:8080"`, server.String(), `"host-a"`, "force_reauth:true", "tls_ca:8 bytes",
			"advertise_routes:[10.0.1.0/24] accept_routes:stored snat_subnet_routes:false", `advertise_exit_node:false exit_node:"gw" exit_node_allow_lan:stored`,
			"ssh:false ssh_users:[alice bob] ssh_allow_root:stored ssh_allow_sftp:false"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s does not contain %s", out, want)
			}
		}
	}
	if got := fmt.Sprintf("%#v", r); !strings.HasPrefix(got, "localapi.UpRequest{") {
		t.Errorf("%%#v = %s", got)
	}
	if got := fmt.Sprint(UpRequest{}); !strings.Contains(got, "auth_key: hostname") || !strings.Contains(got, "tls_ca:none") {
		t.Errorf("no auth key should print an empty auth_key: %s", got)
	}
	if got := fmt.Sprint(UpRequest{TLSCASystem: true}); !strings.Contains(got, "tls_ca:system ") {
		t.Errorf("tls_ca_system: %s", got)
	}

	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"auth_key":"lnauth-x"`) || !strings.Contains(string(b), `"force_reauth":true`) {
		t.Fatalf("JSON lost the auth key: %s", b)
	}
	var back UpRequest
	if err := json.Unmarshal(b, &back); err != nil || !sameJSON(t, back, r) {
		t.Fatalf("JSON round trip differs (err %v)", err)
	}
}

// The route choices keep "absent" apart from "none" through JSON: an
// absent list decodes as nil (the stored routes), an empty one as empty
// (no routes), and absent bools stay nil.
func TestUpRequestRouteChoicesJSON(t *testing.T) {
	for _, c := range []struct {
		r    UpRequest
		json string
	}{
		{UpRequest{}, `{}`},
		{UpRequest{AdvertiseRoutes: []netip.Prefix{}}, `"advertise_routes":[]`},
	} {
		b, _ := json.Marshal(c.r)
		var back UpRequest
		if err := json.Unmarshal(b, &back); err != nil || !strings.Contains(string(b), c.json) || (back.AdvertiseRoutes == nil) != (c.r.AdvertiseRoutes == nil) ||
			back.AcceptRoutes != nil || back.SNATSubnetRoutes != nil {
			t.Errorf("%+v: JSON %s, back %+v (%v)", c.r, b, back, err)
		}
	}
}

// No format verb prints user info of the server URL, even one that is no
// valid URL; JSON still carries the URL as given.
func TestUpRequestRedactsServerURLUserinfo(t *testing.T) {
	const raw = "http://admin:hunter2/x@ctl.example:8080"
	r := UpRequest{ServerURL: raw}
	for _, out := range []string{fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r), fmt.Sprintf("%+v", &r)} {
		if strings.Contains(out, "admin") || strings.Contains(out, "hunter2") || strings.Contains(out, "/x") {
			t.Errorf("formatted request leaks user info: %s", out)
		}
		if !strings.Contains(out, `server_url:"http://[redacted]@ctl.example:8080"`) {
			t.Errorf("%s does not show the redacted server URL", out)
		}
	}
	b, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(b), raw) {
		t.Fatalf("JSON %s, %v: want the URL as given", b, err)
	}
}

// sameJSON reports whether a and b encode alike (UpRequest holds a slice,
// so == does not compile, and the kernel may not import reflect).
func sameJSON(t *testing.T, a, b UpRequest) bool {
	t.Helper()
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return string(ja) == string(jb)
}

// TestBL_82_FilterStatsBothWays: replies are decoded leniently (the CLI's
// json.Unmarshal), so a new daemon's "filter" field is ignored by an
// older CLI's Status, and an older daemon's reply leaves Filter nil.
func TestBL_82_FilterStatsBothWays(t *testing.T) {
	type oldStatus struct { // Status as an older CLI has it
		BackendState string `json:"backend_state"`
	}
	newer, err := json.Marshal(Status{BackendState: StateRunning, Filter: &FilterStats{Enforcing: true, Allowed: 1}})
	if err != nil {
		t.Fatal(err)
	}
	var o oldStatus
	if err := json.Unmarshal(newer, &o); err != nil || o.BackendState != StateRunning {
		t.Fatalf("old CLI, new daemon: %v, %+v from %s", err, o, newer)
	}
	var n Status
	if err := json.Unmarshal([]byte(`{"backend_state":"Running"}`), &n); err != nil || n.Filter != nil {
		t.Fatalf("new CLI, old daemon: %v, %+v", err, n.Filter)
	}
	if !strings.Contains(string(newer), `"filter":{"enforcing":true,"allowed":1,`) {
		t.Fatalf("wire form %s", newer)
	}
}

// ChangesSSH: any SSH field set, even to false or to no users.
func TestP8_ChangesSSH(t *testing.T) {
	no := false
	for _, r := range []UpRequest{{SSH: &no}, {SSHUsers: []string{}}, {SSHAllowRoot: &no}, {SSHAllowSFTP: &no}} {
		if !r.ChangesSSH() {
			t.Errorf("%v: no SSH change seen", r)
		}
	}
	if (UpRequest{ServerURL: "http://s", AcceptRoutes: &no}).ChangesSSH() {
		t.Error("a request without SSH fields changes SSH")
	}
}

// Millis rounds to the tenth of a millisecond and keeps a positive
// sub-0.05 ms round trip at 0.1; latency_ms is left out at zero.
func TestMillis(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want float64
	}{
		{0, 0}, {-time.Millisecond, 0}, {time.Nanosecond, 0.1}, {30 * time.Microsecond, 0.1},
		{149 * time.Microsecond, 0.1}, {150 * time.Microsecond, 0.2}, {1250 * time.Microsecond, 1.3},
		{12345 * time.Microsecond, 12.3}, {2 * time.Second, 2000},
	} {
		if got := Millis(c.d); got != c.want {
			t.Errorf("Millis(%v) = %v, want %v", c.d, got, c.want)
		}
	}
	b, err := json.Marshal(PeerPath{Kind: PathDERP, Region: 1})
	if err != nil || strings.Contains(string(b), "latency_ms") {
		t.Fatalf("%s %v", b, err)
	}
	b, _ = json.Marshal(PeerPath{Kind: PathDirect, LatencyMS: 0.1}) // drop: a plain struct always marshals
	if !strings.Contains(string(b), `"latency_ms":0.1`) {
		t.Fatalf("%s", b)
	}
}
