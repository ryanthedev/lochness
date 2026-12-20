package spawner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

const (
	DefaultTTL          = 2 * time.Hour
	MinTTL              = 15 * time.Minute
	MaxTTL              = 8 * time.Hour
	DefaultMaxInstances = 3
	DefaultJoinTimeout  = 2 * time.Minute
	DefaultPollInterval = 2 * time.Second
)

var (
	ErrCapacity   = errors.New("maximum concurrent ephemeral exit nodes reached")
	ErrNotFound   = errors.New("exit node not found")
	ErrBadRequest = errors.New("invalid request")
	ErrNoProvider = errors.New("unknown provider")
	ErrBadRegion  = errors.New("unknown region")
)

// ManagerConfig configures Manager.
type ManagerConfig struct {
	ServerURL    string
	ServerKey    string
	StatePath    string
	NodeTags     []string      // optional tags attached to minted pre-auth keys
	DefaultTTL   time.Duration // default 2h
	MaxInstances int           // default 3
	JoinTimeout  time.Duration // default 2m
	PollInterval time.Duration // default 2s
	Admin        AdminClient
	Providers    []Provider
	Now          func() time.Time // optional clock seam for tests
	Logf         func(format string, args ...any)
}

type stateFile struct {
	V         int        `json:"v"`
	Instances []Instance `json:"instances"`
}

// Manager orchestrates ephemeral exit-node launches, TTL extensions,
// teardowns, and orphan reconciliation.
type Manager struct {
	cfg       ManagerConfig
	providers map[string]Provider
	order     []string
	now       func() time.Time
	logf      func(string, ...any)

	mu        sync.Mutex
	instances map[string]*Instance
	wg        sync.WaitGroup
}

// NewManager initializes a Manager and loads any persisted state.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.ServerURL == "" {
		return nil, fmt.Errorf("spawner: ServerURL is required")
	}
	if cfg.Admin == nil {
		return nil, fmt.Errorf("spawner: AdminClient is required")
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = DefaultTTL
	}
	if cfg.MaxInstances <= 0 {
		cfg.MaxInstances = DefaultMaxInstances
	}
	if cfg.JoinTimeout <= 0 {
		cfg.JoinTimeout = DefaultJoinTimeout
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	logFn := cfg.Logf
	if logFn == nil {
		logFn = log.Printf
	}
	provs := make(map[string]Provider, len(cfg.Providers))
	order := make([]string, 0, len(cfg.Providers))
	for _, p := range cfg.Providers {
		if _, dup := provs[p.ID()]; dup {
			return nil, fmt.Errorf("spawner: duplicate provider %q", p.ID())
		}
		provs[p.ID()] = p
		order = append(order, p.ID())
	}
	m := &Manager{
		cfg:       cfg,
		providers: provs,
		order:     order,
		now:       nowFn,
		logf:      logFn,
		instances: make(map[string]*Instance),
	}
	if cfg.StatePath != "" {
		if err := m.loadState(); err != nil {
			return nil, err
		}
		// Any instance persisted in StatusLaunching lost its launch goroutine
		// across restart; move it to StatusDestroying so Reap cleans it up.
		var dirty bool
		for _, inst := range m.instances {
			if inst.Status == StatusLaunching {
				inst.Status = StatusDestroying
				inst.Step = "Cleaning up interrupted launch"
				dirty = true
			}
			if inst.Provider != "" && m.providers[inst.Provider] == nil {
				m.logf("spawner: WARNING: persisted instance %q references unconfigured provider %q", inst.Hostname, inst.Provider)
			}
		}
		if dirty {
			m.saveStateLocked()
		}
	}
	return m, nil
}

// Providers returns the configured provider catalog in registration order.
func (m *Manager) Providers() []ProviderInfo {
	out := make([]ProviderInfo, 0, len(m.order))
	for _, id := range m.order {
		p := m.providers[id]
		out = append(out, ProviderInfo{
			ID:      p.ID(),
			Name:    p.DisplayName(),
			Regions: p.Regions(),
		})
	}
	return out
}

// Instances returns all tracked instances, newest first.
func (m *Manager) Instances() []Instance {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Instance, 0, len(m.instances))
	for _, inst := range m.instances {
		out = append(out, *inst)
	}
	slices.SortFunc(out, func(a, b Instance) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// MaxInstances returns the configured concurrency cap.
func (m *Manager) MaxInstances() int { return m.cfg.MaxInstances }

// Launch validates the request, reserves a concurrency slot, and launches the
// exit node asynchronously. The returned Instance has StatusLaunching and
// advances through steps until StatusReady or StatusFailed.
func (m *Manager) Launch(providerID, regionID string, ttl time.Duration) (Instance, error) {
	p, ok := m.providers[providerID]
	if !ok {
		return Instance{}, fmt.Errorf("%w: %q", ErrNoProvider, providerID)
	}
	var reg Region
	var found bool
	for _, r := range p.Regions() {
		if r.ID == regionID {
			reg = r
			found = true
			break
		}
	}
	if !found {
		return Instance{}, fmt.Errorf("%w: %q for provider %q", ErrBadRegion, regionID, providerID)
	}
	if ttl == 0 {
		ttl = m.cfg.DefaultTTL
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return Instance{}, fmt.Errorf("%w: ttl must be between %v and %v", ErrBadRequest, MinTTL, MaxTTL)
	}

	m.mu.Lock()
	active := 0
	for _, inst := range m.instances {
		if inst.Status == StatusLaunching || inst.Status == StatusReady || inst.Status == StatusDestroying || inst.ProviderID != "" {
			active++
		}
	}
	if active >= m.cfg.MaxInstances {
		m.mu.Unlock()
		return Instance{}, fmt.Errorf("%w (%d/%d active)", ErrCapacity, active, m.cfg.MaxInstances)
	}

	id := newID()
	short := id[:4]
	now := m.now()
	inst := &Instance{
		ID:         id,
		Provider:   providerID,
		Region:     reg.ID,
		RegionName: fmt.Sprintf("%s (%s)", reg.Name, reg.Country),
		Hostname:   fmt.Sprintf("%s-%s-%s", providerID, sanitizeHostPart(reg.ID), short),
		Status:     StatusLaunching,
		Step:       "Creating join key",
		HourlyUSD:  reg.HourlyUSD,
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
	}
	m.instances[id] = inst
	m.saveStateLocked()
	snap := *inst
	m.mu.Unlock()

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.runLaunch(p, snap, ttl)
	}()
	return snap, nil
}

// Wait blocks until all in-flight async launches complete (used in tests/shutdown).
func (m *Manager) Wait() { m.wg.Wait() }

func (m *Manager) runLaunch(p Provider, inst Instance, ttl time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), m.cfg.JoinTimeout+30*time.Second)
	defer cancel()

	keyResp, err := m.cfg.Admin.CreatePreAuthKey(ctx, wire.AdminCreatePreAuthKey{
		Ephemeral: true,
		Expiry:    "15m",
		Tags:      m.cfg.NodeTags,
	})
	if err != nil {
		m.failLaunch(inst.ID, fmt.Errorf("create pre-auth key: %w", err), true)
		return
	}

	m.setStep(inst.ID, "Booting "+p.ID()+" VM in "+inst.Region)
	// Machine-side failsafe TTL is +10m beyond the spawner's own TTL so
	// normal Extend calls work while guaranteeing self-destruction if the
	// spawner dies permanently.
	pInst, err := p.Launch(ctx, LaunchSpec{
		InstanceID: inst.ID,
		Hostname:   inst.Hostname,
		Region:     inst.Region,
		ServerURL:  m.cfg.ServerURL,
		ServerKey:  m.cfg.ServerKey,
		AuthKey:    keyResp.Key,
		MaxTTL:     MaxTTL + 10*time.Minute,
	})
	if err != nil {
		m.failLaunch(inst.ID, err, true)
		return
	}

	m.mu.Lock()
	if cur, ok := m.instances[inst.ID]; ok {
		cur.ProviderID = pInst.ProviderID
		cur.Step = "Waiting for node to join mesh"
		m.saveStateLocked()
	}
	m.mu.Unlock()

	// Poll lochness-server until the node registers with our hostname.
	nodeID, err := m.waitForNode(ctx, inst.Hostname)
	if err != nil {
		destroyed := m.rollback(p, pInst.ProviderID, 0)
		m.failLaunch(inst.ID, fmt.Errorf("waiting for node %q to join: %w", inst.Hostname, err), destroyed)
		return
	}

	m.setStep(inst.ID, "Approving exit routes")
	if err := m.cfg.Admin.ApproveExitRoutes(ctx, nodeID); err != nil {
		destroyed := m.rollback(p, pInst.ProviderID, nodeID)
		m.failLaunch(inst.ID, fmt.Errorf("approve exit routes: %w", err), destroyed)
		return
	}

	var readyAt time.Time
	var becameReady bool
	m.mu.Lock()
	if cur, ok := m.instances[inst.ID]; ok && cur.Status == StatusLaunching {
		cur.NodeID = nodeID
		cur.Status = StatusReady
		cur.Step = "Ready"
		cur.Error = ""
		readyAt = cur.ExpiresAt
		becameReady = true
		m.saveStateLocked()
	}
	m.mu.Unlock()
	if becameReady {
		m.logf("spawner: %s ready in %v (%s/%s, node %d, expires %s)", inst.Hostname, m.now().Sub(inst.CreatedAt).Round(time.Second), inst.Provider, inst.Region, nodeID, readyAt.Format(time.RFC3339))
	}
}

func (m *Manager) waitForNode(ctx context.Context, hostname string) (uint64, error) {
	deadline := time.NewTimer(m.cfg.JoinTimeout)
	defer deadline.Stop()
	tick := time.NewTicker(m.cfg.PollInterval)
	defer tick.Stop()

	check := func() (uint64, bool, error) {
		nodes, err := m.cfg.Admin.ListNodes(ctx)
		if err != nil {
			return 0, false, err
		}
		for _, n := range nodes {
			if n.Name == hostname && !n.Expired {
				return n.ID, true, nil
			}
		}
		return 0, false, nil
	}

	var lastErr string
	logPollErr := func(err error) {
		if s := err.Error(); s != lastErr {
			lastErr = s
			m.logf("spawner: poll nodes for %s: %v", hostname, err)
		}
	}
	if id, ok, err := check(); ok {
		return id, nil
	} else if err != nil {
		logPollErr(err)
	}
	for {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-deadline.C:
			return 0, fmt.Errorf("timed out after %v", m.cfg.JoinTimeout)
		case <-tick.C:
			if id, ok, err := check(); ok {
				return id, nil
			} else if err != nil {
				logPollErr(err)
			}
		}
	}
}

func (m *Manager) rollback(p Provider, providerID string, nodeID uint64) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	vmDestroyed := true
	if providerID != "" {
		if err := p.Destroy(ctx, providerID); err != nil {
			vmDestroyed = false
			m.logf("spawner: rollback destroy %s/%s: %v", p.ID(), providerID, err)
		}
	}
	if nodeID != 0 {
		if err := m.cfg.Admin.DeleteNode(ctx, nodeID); err != nil {
			m.logf("spawner: rollback delete node %d: %v", nodeID, err)
		}
	}
	return vmDestroyed
}

func (m *Manager) setStep(id, step string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.instances[id]; ok {
		cur.Step = step
		m.saveStateLocked()
	}
}

func (m *Manager) failLaunch(id string, err error, vmDestroyed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.instances[id]; ok {
		cur.Error = err.Error()
		if vmDestroyed {
			cur.ProviderID = ""
			cur.Status = StatusFailed
			cur.Step = "Failed"
		} else {
			cur.Status = StatusDestroying
			cur.Step = "Retrying cleanup"
		}
		m.saveStateLocked()
	}
	m.logf("spawner: launch %s failed: %v", id, err)
}

// Extend adds delta to an active instance's ExpiresAt, capped at MaxTTL from now.
func (m *Manager) Extend(id string, delta time.Duration) (Instance, error) {
	if delta <= 0 {
		return Instance{}, fmt.Errorf("%w: extend duration must be positive", ErrBadRequest)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[id]
	if !ok {
		return Instance{}, ErrNotFound
	}
	if inst.Status != StatusReady && inst.Status != StatusLaunching {
		return Instance{}, fmt.Errorf("%w: cannot extend instance in state %s", ErrBadRequest, inst.Status)
	}
	next := inst.ExpiresAt.Add(delta)
	if capAt := inst.CreatedAt.Add(MaxTTL); next.After(capAt) {
		next = capAt
	}
	inst.ExpiresAt = next
	m.saveStateLocked()
	m.logf("spawner: extended %s (expires %s)", inst.Hostname, inst.ExpiresAt.Format(time.RFC3339))
	return *inst, nil
}

// Destroy tears down the cloud VM/Machine, deletes the node from lochness-server,
// and removes the instance from local state.
func (m *Manager) Destroy(ctx context.Context, id string) error {
	m.mu.Lock()
	inst, ok := m.instances[id]
	if !ok {
		m.mu.Unlock()
		return ErrNotFound
	}
	snap := *inst
	inst.Status = StatusDestroying
	inst.Step = "Destroying"
	m.saveStateLocked()
	m.mu.Unlock()

	var errs []error
	if snap.ProviderID != "" {
		p, ok := m.providers[snap.Provider]
		if !ok {
			errs = append(errs, fmt.Errorf("provider %q is not configured; refusing to drop live VM %s", snap.Provider, snap.ProviderID))
		} else if err := p.Destroy(ctx, snap.ProviderID); err != nil {
			errs = append(errs, fmt.Errorf("provider destroy: %w", err))
		}
	}
	if snap.NodeID != 0 {
		if err := m.cfg.Admin.DeleteNode(ctx, snap.NodeID); err != nil {
			errs = append(errs, fmt.Errorf("admin delete node: %w", err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	m.mu.Lock()
	delete(m.instances, id)
	m.saveStateLocked()
	m.mu.Unlock()
	m.logf("spawner: destroyed %s (%s/%s)", snap.Hostname, snap.Provider, snap.Region)
	return nil
}

// Reap destroys any tracked instances past ExpiresAt, prunes old failed entries,
// and destroys orphaned provider VMs tagged by lochness-spawner that are no
// longer tracked locally.
func (m *Manager) Reap(ctx context.Context) {
	now := m.now()
	var expired []string

	m.mu.Lock()
	knownProviderIDs := make(map[string]bool)
	for id, inst := range m.instances {
		if inst.ProviderID != "" {
			knownProviderIDs[inst.Provider+"/"+inst.ProviderID] = true
		}
		if inst.Status == StatusDestroying || ((inst.Status == StatusReady || inst.Status == StatusLaunching) && !now.Before(inst.ExpiresAt)) {
			expired = append(expired, id)
		}
		if inst.Status == StatusFailed && now.Sub(inst.CreatedAt) > 30*time.Minute {
			delete(m.instances, id)
		}
	}
	m.saveStateLocked()
	m.mu.Unlock()

	for _, id := range expired {
		m.logf("spawner: reaping expired instance %s", id)
		if err := m.Destroy(ctx, id); err != nil {
			m.logf("spawner: reap destroy %s: %v", id, err)
		}
	}

	// Sweep each provider for orphaned VMs (e.g., created before a crash) and
	// reconcile Ready instances whose cloud VM vanished externally.
	for _, pid := range m.order {
		p := m.providers[pid]
		list, err := p.List(ctx)
		if err != nil {
			m.logf("spawner: orphan sweep list %s: %v", pid, err)
			continue
		}
		liveIDs := make(map[string]bool, len(list))
		for _, pi := range list {
			liveIDs[pi.ProviderID] = true
			key := pid + "/" + pi.ProviderID
			if knownProviderIDs[key] {
				continue
			}
			// Give brand-new VMs (< 2m) a grace period in case a launch is mid-flight.
			if !pi.CreatedAt.IsZero() && now.Sub(pi.CreatedAt) < 2*time.Minute {
				continue
			}
			m.logf("spawner: reaping orphaned %s VM %s (%s)", pid, pi.ProviderID, pi.Hostname)
			if err := p.Destroy(ctx, pi.ProviderID); err != nil {
				m.logf("spawner: orphan destroy %s/%s: %v", pid, pi.ProviderID, err)
			}
		}
		var vanished []Instance
		m.mu.Lock()
		for id, inst := range m.instances {
			if inst.Provider == pid && inst.Status == StatusReady && inst.ProviderID != "" && !liveIDs[inst.ProviderID] && now.Sub(inst.CreatedAt) >= 2*time.Minute {
				vanished = append(vanished, *inst)
				delete(m.instances, id)
			}
		}
		if len(vanished) > 0 {
			m.saveStateLocked()
		}
		m.mu.Unlock()
		for _, v := range vanished {
			m.logf("spawner: %s vanished from %s; cleaning up node %d", v.Hostname, pid, v.NodeID)
			if v.NodeID != 0 {
				if err := m.cfg.Admin.DeleteNode(ctx, v.NodeID); err != nil {
					m.logf("spawner: delete vanished node %d: %v", v.NodeID, err)
				}
			}
		}
	}
}

// RunReaper runs Reap immediately on start and every interval until ctx ends.
func (m *Manager) RunReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	m.Reap(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Reap(ctx)
		}
	}
}

func (m *Manager) loadState() error {
	raw, err := os.ReadFile(m.cfg.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("spawner: read state: %w", err)
	}
	var sf stateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return fmt.Errorf("spawner: decode state: %w", err)
	}
	for i := range sf.Instances {
		inst := sf.Instances[i]
		m.instances[inst.ID] = &inst
	}
	return nil
}

func (m *Manager) saveStateLocked() {
	if m.cfg.StatePath == "" {
		return
	}
	sf := stateFile{V: 1, Instances: make([]Instance, 0, len(m.instances))}
	for _, inst := range m.instances {
		sf.Instances = append(sf.Instances, *inst)
	}
	raw, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		m.logf("spawner: marshal state: %v", err)
		return
	}
	dir := filepath.Dir(m.cfg.StatePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		m.logf("spawner: mkdir state dir: %v", err)
		return
	}
	tmp := m.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		m.logf("spawner: write state: %v", err)
		return
	}
	if err := os.Rename(tmp, m.cfg.StatePath); err != nil {
		m.logf("spawner: rename state: %v", err)
	}
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // drop: crypto/rand.Read never fails in Go 1.24+
	return hex.EncodeToString(b)
}

func sanitizeHostPart(s string) string {
	s = strings.ToLower(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			_, _ = b.WriteRune(r) // drop: strings.Builder.WriteRune never returns an error
		}
	}
	return b.String()
}
