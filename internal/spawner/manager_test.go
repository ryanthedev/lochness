package spawner

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

type fakeProvider struct {
	id         string
	mu         sync.Mutex
	vms        map[string]ProviderInstance
	launchErr  error
	destroyErr error
	onLaunch   func(spec LaunchSpec)
	seq        int
}

func newFakeProvider(id string) *fakeProvider {
	return &fakeProvider{id: id, vms: make(map[string]ProviderInstance)}
}

func (f *fakeProvider) ID() string          { return f.id }
func (f *fakeProvider) DisplayName() string { return "Fake " + f.id }
func (f *fakeProvider) Regions() []Region {
	return []Region{
		{ID: "nrt", Name: "Tokyo", Country: "JP", HourlyUSD: 0.003},
		{ID: "lhr", Name: "London", Country: "GB", HourlyUSD: 0.003},
	}
}

func (f *fakeProvider) Launch(_ context.Context, spec LaunchSpec) (ProviderInstance, error) {
	f.mu.Lock()
	if f.launchErr != nil {
		err := f.launchErr
		f.mu.Unlock()
		return ProviderInstance{}, err
	}
	f.seq++
	pid := f.id + "-vm-" + string(rune('0'+f.seq))
	pi := ProviderInstance{
		ProviderID: pid,
		InstanceID: spec.InstanceID,
		Hostname:   spec.Hostname,
		Region:     spec.Region,
		CreatedAt:  time.Now().UTC(),
	}
	f.vms[pid] = pi
	cb := f.onLaunch
	f.mu.Unlock()
	if cb != nil {
		cb(spec)
	}
	return pi, nil
}

func (f *fakeProvider) Destroy(_ context.Context, providerID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.destroyErr != nil {
		return f.destroyErr
	}
	delete(f.vms, providerID)
	return nil
}

func (f *fakeProvider) List(_ context.Context) ([]ProviderInstance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]ProviderInstance, 0, len(f.vms))
	for _, v := range f.vms {
		out = append(out, v)
	}
	return out, nil
}

type fakeAdmin struct {
	mu         sync.Mutex
	nodes      map[uint64]wire.AdminNode
	approved   map[uint64]bool
	nextNodeID uint64
	approveErr error
	createErr  error
}

func newFakeAdmin() *fakeAdmin {
	return &fakeAdmin{
		nodes:      make(map[uint64]wire.AdminNode),
		approved:   make(map[uint64]bool),
		nextNodeID: 10,
	}
}

func (a *fakeAdmin) register(name string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextNodeID++
	id := a.nextNodeID
	a.nodes[id] = wire.AdminNode{ID: id, Name: name, Ephemeral: true}
	return id
}

func (a *fakeAdmin) CreatePreAuthKey(_ context.Context, _ wire.AdminCreatePreAuthKey) (wire.AdminCreatedPreAuthKey, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.createErr != nil {
		return wire.AdminCreatedPreAuthKey{}, a.createErr
	}
	return wire.AdminCreatedPreAuthKey{Key: "lk_test_12345"}, nil
}

func (a *fakeAdmin) ListNodes(_ context.Context) ([]wire.AdminNode, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]wire.AdminNode, 0, len(a.nodes))
	for _, n := range a.nodes {
		out = append(out, n)
	}
	return out, nil
}

func (a *fakeAdmin) ApproveExitRoutes(_ context.Context, nodeID uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.approveErr != nil {
		return a.approveErr
	}
	a.approved[nodeID] = true
	return nil
}

func (a *fakeAdmin) DeleteNode(_ context.Context, nodeID uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.nodes, nodeID)
	delete(a.approved, nodeID)
	return nil
}

func TestValidateTailnetBind(t *testing.T) {
	good := []string{"10.64.0.1:8090", "127.0.0.1:8090", "[::1]:8090", "100.64.0.1:8090", "[fd7a:115c:a1e0::1]:8090"}
	for _, addr := range good {
		if err := ValidateTailnetBind(addr); err != nil {
			t.Errorf("ValidateTailnetBind(%q) = %v, want nil", addr, err)
		}
	}
	bad := []string{":8090", "0.0.0.0:8090", "[::]:8090", "8.8.8.8:8090", "203.0.113.10:8090", "localhost:8090", "10.64.0.1"}
	for _, addr := range bad {
		if err := ValidateTailnetBind(addr); err == nil {
			t.Errorf("ValidateTailnetBind(%q) = nil, want error", addr)
		}
	}
}

func TestManagerLaunchExtendDestroyAndCap(t *testing.T) {
	now := time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC)
	admin := newFakeAdmin()
	fp := newFakeProvider("fly")
	fp.onLaunch = func(spec LaunchSpec) {
		admin.register(spec.Hostname)
	}

	statePath := filepath.Join(t.TempDir(), "state.json")
	m, err := NewManager(ManagerConfig{
		ServerURL:    "https://vpn.example.com",
		StatePath:    statePath,
		MaxInstances: 2,
		JoinTimeout:  2 * time.Second,
		PollInterval: 10 * time.Millisecond,
		Admin:        admin,
		Providers:    []Provider{fp},
		Now:          func() time.Time { return now },
		Logf:         func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}

	inst1, err := m.Launch("fly", "nrt", 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	inst2, err := m.Launch("fly", "lhr", 1*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// 3rd launch must be refused by MaxInstances=2 cap.
	if _, err := m.Launch("fly", "nrt", 1*time.Hour); !errors.Is(err, ErrCapacity) {
		t.Fatalf("3rd Launch err = %v, want ErrCapacity", err)
	}
	m.Wait()

	list := m.Instances()
	if len(list) != 2 {
		t.Fatalf("Instances len = %d, want 2", len(list))
	}
	for _, it := range list {
		if it.Status != StatusReady || it.NodeID == 0 {
			t.Fatalf("instance not ready: %+v", it)
		}
		if !admin.approved[it.NodeID] {
			t.Fatalf("exit routes not approved for node %d", it.NodeID)
		}
	}

	// Extend inst2 by 1h.
	ext, err := m.Extend(inst2.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !ext.ExpiresAt.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("extended ExpiresAt = %v, want %v", ext.ExpiresAt, now.Add(2*time.Hour))
	}

	// Destroy inst1.
	if err := m.Destroy(context.Background(), inst1.ID); err != nil {
		t.Fatal(err)
	}
	if got := len(m.Instances()); got != 1 {
		t.Fatalf("after Destroy, Instances len = %d, want 1", got)
	}
	if vms, _ := fp.List(context.Background()); len(vms) != 1 {
		t.Fatalf("after Destroy, provider VMs = %d, want 1", len(vms))
	}

	// Advance clock past inst2's TTL and reap.
	now = now.Add(3 * time.Hour)
	m.Reap(context.Background())
	if got := len(m.Instances()); got != 0 {
		t.Fatalf("after Reap, Instances len = %d, want 0", got)
	}
	if vms, _ := fp.List(context.Background()); len(vms) != 0 {
		t.Fatalf("after Reap, provider VMs = %d, want 0", len(vms))
	}
}

func TestManagerRollbackOnApproveFailure(t *testing.T) {
	admin := newFakeAdmin()
	admin.approveErr = errors.New("boom")
	fp := newFakeProvider("fly")
	fp.onLaunch = func(spec LaunchSpec) {
		admin.register(spec.Hostname)
	}

	m, err := NewManager(ManagerConfig{
		ServerURL:    "https://vpn.example.com",
		JoinTimeout:  2 * time.Second,
		PollInterval: 10 * time.Millisecond,
		Admin:        admin,
		Providers:    []Provider{fp},
		Logf:         func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.Launch("fly", "nrt", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	m.Wait()

	list := m.Instances()
	if len(list) != 1 || list[0].Status != StatusFailed {
		t.Fatalf("expected failed instance, got %+v", list)
	}
	if vms, _ := fp.List(context.Background()); len(vms) != 0 {
		t.Fatalf("rollback left %d VMs behind", len(vms))
	}
	if nodes, _ := admin.ListNodes(context.Background()); len(nodes) != 0 {
		t.Fatalf("rollback left %d admin nodes behind", len(nodes))
	}
}

func TestManagerReapOrphans(t *testing.T) {
	now := time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC)
	admin := newFakeAdmin()
	fp := newFakeProvider("fly")
	fp.vms["orphan-1"] = ProviderInstance{
		ProviderID: "orphan-1",
		Hostname:   "fly-nrt-old",
		Region:     "nrt",
		CreatedAt:  now.Add(-10 * time.Minute),
	}

	m, err := NewManager(ManagerConfig{
		ServerURL: "https://vpn.example.com",
		Admin:     admin,
		Providers: []Provider{fp},
		Now:       func() time.Time { return now },
		Logf:      func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	m.Reap(context.Background())
	if vms, _ := fp.List(context.Background()); len(vms) != 0 {
		t.Fatalf("orphan not reaped: %+v", vms)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func handlerClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	}
}

func TestFlyAndLinodeHTTPProviders(t *testing.T) {
	flyCli := handlerClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/apps/my-app/machines":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "m_123", "region": "nrt", "state": "started"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/apps/my-app/machines":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "m_123", "region": "nrt", "state": "started", "config": map[string]any{"metadata": map[string]string{"lochness_spawner": "1", "lochness_instance": "i1"}}},
				{"id": "m_other", "region": "lax", "state": "started", "config": map[string]any{"metadata": map[string]string{}}},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/apps/my-app/machines/m_123":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))

	fp, err := NewFlyProvider(FlyConfig{Token: "tok", App: "my-app", Image: "img", APIBase: "https://fly.test", Client: flyCli})
	if err != nil {
		t.Fatal(err)
	}
	pi, err := fp.Launch(context.Background(), LaunchSpec{InstanceID: "i1", Hostname: "fly-nrt-1", Region: "nrt", MaxTTL: time.Hour})
	if err != nil || pi.ProviderID != "m_123" {
		t.Fatalf("Fly Launch = (%+v, %v)", pi, err)
	}
	list, err := fp.List(context.Background())
	if err != nil || len(list) != 1 || list[0].ProviderID != "m_123" {
		t.Fatalf("Fly List = (%+v, %v)", list, err)
	}
	if err := fp.Destroy(context.Background(), "m_123"); err != nil {
		t.Fatalf("Fly Destroy: %v", err)
	}

	linCli := handlerClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v4/linode/instances":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 999, "label": "linode-ap-west-1", "region": "ap-west"})
		case r.Method == http.MethodGet && r.URL.Path == "/v4/linode/instances":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": 999, "label": "linode-ap-west-1", "region": "ap-west", "tags": []string{"lochness-spawner", "lochness-id:i2"}},
					{"id": 100, "label": "prod-box", "region": "us-west", "tags": []string{"prod"}},
				},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v4/linode/instances/999":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))

	lp, err := NewLinodeProvider(LinodeConfig{Token: "tok", BinaryURL: "https://example.com/lochness.tgz", APIBase: "https://linode.test", Client: linCli})
	if err != nil {
		t.Fatal(err)
	}
	// Verify zoneless Linode timestamps decode as UTC.
	var lt linodeTime
	if err := json.Unmarshal([]byte(`"2026-12-16T21:00:00"`), &lt); err != nil || lt.UTC().Year() != 2026 {
		t.Fatalf("linodeTime unmarshal = (%v, %v)", lt, err)
	}
	lpi, err := lp.Launch(context.Background(), LaunchSpec{InstanceID: "i2", Hostname: "linode-ap-west-1", Region: "ap-west", MaxTTL: time.Hour})
	if err != nil || lpi.ProviderID != "999" {
		t.Fatalf("Linode Launch = (%+v, %v)", lpi, err)
	}
	llist, err := lp.List(context.Background())
	if err != nil || len(llist) != 1 || llist[0].ProviderID != "999" {
		t.Fatalf("Linode List = (%+v, %v)", llist, err)
	}
	if err := lp.Destroy(context.Background(), "999"); err != nil {
		t.Fatalf("Linode Destroy: %v", err)
	}
}
