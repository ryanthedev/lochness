package core_test

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// recNotifier records notifications; hook (if set) runs inside
// NotifyNodeChanged.
type recNotifier struct {
	mu      sync.Mutex
	changed []uint64
	all     int
	hook    func(id uint64)
}

func (n *recNotifier) NotifyNodeChanged(id uint64) {
	n.mu.Lock()
	n.changed = append(n.changed, id)
	hook := n.hook
	n.mu.Unlock()
	if hook != nil {
		hook(id)
	}
}

func (n *recNotifier) NotifyAll() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.all++
}

func (n *recNotifier) allCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.all
}

func (n *recNotifier) count(id uint64) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, x := range n.changed {
		if x == id {
			c++
		}
	}
	return c
}

// blockStore makes the View after arm wait in ListNodes until release:
// entered is signalled once it is waiting.
type blockStore struct {
	core.Store
	mu      sync.Mutex
	armed   bool
	entered chan struct{}
	release chan struct{}
}

func (b *blockStore) arm() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.armed, b.entered, b.release = true, make(chan struct{}), make(chan struct{})
}

func (b *blockStore) View(ctx context.Context, fn func(core.Tx) error) error {
	b.mu.Lock()
	armed, entered, release := b.armed, b.entered, b.release
	b.armed = false
	b.mu.Unlock()
	return b.Store.View(ctx, func(tx core.Tx) error {
		err := fn(tx) // reads the snapshot first, as ListNodes does
		if armed {
			close(entered)
			<-release
		}
		return err
	})
}

// pollEnv is a Service with Run going, a recording Notifier and a
// blocking store; cli is a second Service on the same data, as the
// lochness-server subcommands are in their own process.
type pollEnv struct {
	*hubEnv
	notes *recNotifier
	bs    *blockStore
	cli   *core.Service
}

func newPollEnv(t *testing.T) *pollEnv {
	t.Helper()
	p := &pollEnv{notes: &recNotifier{}, bs: &blockStore{}}
	p.hubEnv = newHubEnv(t, core.HubConfig{}, func(d *core.Deps) {
		p.bs.Store = d.Store
		d.Store, d.Notifier = p.bs, p.notes
	})
	p.cli = core.New(core.Deps{Store: p.store.Store, Clock: p.clock, Random: storetest.NewSeqRand(100)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.svc.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return p
}

// poll lets Run's next generation check happen.
func (p *pollEnv) poll() { p.clock.Advance(core.GenerationPollInterval) }

// pollUntilEntered polls until a reload is waiting inside the armed View
// (Run may not have armed its timer yet when a poll comes).
func (p *pollEnv) pollUntilEntered(t *testing.T) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		p.poll()
		select {
		case <-p.bs.entered:
			return
		case <-deadline:
			t.Fatal("no reload reached ListNodes")
		case <-time.After(time.Millisecond):
		}
	}
}

// eventually waits up to 5 s of real time for cond.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// cliDelete deletes node id from "another process" and waits until Run
// has handled it: the Notifier is told and a stream of it is closed.
func (p *pollEnv) cliDelete(t *testing.T, id uint64, k *sink) {
	t.Helper()
	before := p.notes.count(id)
	if err := p.cli.DeleteNode(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the CLI delete to be noticed", func() bool {
		p.poll()
		return p.notes.count(id) > before && (k == nil || k.isClosed())
	})
}

func (p *pollEnv) openStream(t *testing.T, i byte) *sink {
	t.Helper()
	k := newSink()
	if _, err := p.svc.OpenStream(t.Context(), storetest.MachineKey(int(i)), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(int(i))}, k); err != nil {
		t.Fatal(err)
	}
	return k
}

// DW-1.10: a Register started while a reload is inside ListNodes waits
// for the reload, and its node is not treated as removed (no stream
// close, no Notifier call beyond the register's own), by that reload or
// the next; a later CLI delete of it is found by the next reload. The
// same holds when the register commits first.
func TestDW_1_10_RegisterDuringReload(t *testing.T) {
	p := newPollEnv(t)
	p.join(t, 1)
	p.bs.arm()
	p.pollUntilEntered(t) // the first reload blocks inside ListNodes
	registered := make(chan uint64)
	go func() {
		r, err := p.svc.Register(context.Background(), storetest.MachineKey(2), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(2), AuthKey: p.key})
		if err != nil || !r.Authorized {
			t.Errorf("register: %+v %v", r, err)
		}
		registered <- r.NodeID
	}()
	select {
	case <-registered:
		t.Fatal("Register committed while a reload was between ListNodes and its diff")
	case <-time.After(50 * time.Millisecond):
	}
	close(p.bs.release)
	id := <-registered
	k := p.openStream(t, 2)
	base := p.notes.count(id) // the register's and the stream's own notifications
	// A generation bump makes the next reload run; node 2 must survive it.
	if _, _, err := p.cli.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour}); err != nil {
		t.Fatal(err)
	}
	p.bs.arm()
	p.pollUntilEntered(t) // that reload has read the node set
	close(p.bs.release)
	time.Sleep(10 * time.Millisecond) // a removal would follow its diff at once
	if k.isClosed() || p.notes.count(id) != base {
		t.Fatalf("registered node treated as removed: closed %v, notifications %d", k.isClosed(), p.notes.count(id))
	}
	p.cliDelete(t, id, k)

	// The register commits first.
	id3 := p.join(t, 3)
	k3 := p.openStream(t, 3)
	base = p.notes.count(id3)
	if _, _, err := p.cli.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		p.poll()
		time.Sleep(5 * time.Millisecond)
	}
	if k3.isClosed() || p.notes.count(id3) != base {
		t.Fatalf("node registered before the reload treated as removed: closed %v, notifications %d", k3.isClosed(), p.notes.count(id3))
	}
	p.cliDelete(t, id3, k3)
}

// DW-1.10: Notifier and stream-close calls come after the held-set mutex
// is released: a Notifier that registers a node from inside
// NotifyNodeChanged completes instead of deadlocking.
func TestDW_1_10_NotifyOutsideMutex(t *testing.T) {
	p := newPollEnv(t)
	victim := p.join(t, 1)
	k := p.openStream(t, 1)
	p.poll() // initial reload
	done := make(chan error, 1)
	p.notes.mu.Lock()
	p.notes.hook = func(id uint64) {
		if id != victim {
			return
		}
		p.notes.mu.Lock()
		p.notes.hook = nil
		p.notes.mu.Unlock()
		_, err := p.svc.Register(context.Background(), storetest.MachineKey(5), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(5), AuthKey: p.key})
		done <- err
	}
	p.notes.mu.Unlock()
	if err := p.cli.DeleteNode(t.Context(), victim); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for {
		p.poll()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			eventually(t, "the deleted node's stream to close", k.isClosed)
			return
		case <-deadline:
			t.Fatal("Register inside NotifyNodeChanged deadlocked")
		case <-time.After(time.Millisecond):
		}
	}
}

// A node deleted by another process while it has no stream is still
// found (the full-node-set diff) and every peer is told.
func TestCLIDeleteWithoutStream(t *testing.T) {
	p := newPollEnv(t)
	id := p.join(t, 1)
	p.join(t, 2)
	p.poll()
	p.cliDelete(t, id, nil)
	if p.notes.count(id) != 2 { // register, then the removal
		t.Fatalf("notifications for node %d: %d", id, p.notes.count(id))
	}
}

// Run logs a failing generation read or reload and retries at the next
// poll; a reload that failed is redone even if the generation did not
// change again.
func TestRunStoreFailures(t *testing.T) {
	p := newPollEnv(t)
	id := p.join(t, 1)
	p.poll()
	p.store.set("Generation")
	eventually(t, "the generation failure to be logged", func() bool {
		p.poll()
		return p.logs.Has("watching the store for admin writes")
	})
	p.store.set("View")
	if err := p.cli.DeleteNode(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		p.poll()
		time.Sleep(2 * time.Millisecond)
	}
	if p.notes.count(id) != 1 {
		t.Fatal("deletion handled while ListNodes fails")
	}
	p.store.set()
	eventually(t, "the deletion after the store recovered", func() bool {
		p.poll()
		return p.notes.count(id) == 2
	})
	if !slices.Contains(p.svc.Streams(), id) && p.logs.Has("removed by another process") {
		return
	}
	t.Fatal("no removal log")
}
