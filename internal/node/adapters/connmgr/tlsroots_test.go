package connmgr

import (
	"crypto/tls"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// tlsRig is a rig whose relay speaks TLS with the certificate in *cert,
// read at each dial.
type tlsRig struct {
	*rig
	cert atomic.Pointer[tls.Config]

	mu    sync.Mutex
	conns []net.Conn // the relay's conns, closed at cleanup
}

func newTLSRig(t *testing.T) *tlsRig {
	t.Helper()
	tr := &tlsRig{}
	tr.rig = newRig(t, func(o *Options) {
		o.Dial = derpfake.Pipe(func(_ int, nc net.Conn) {
			qc := queuedWrites(nc)
			tr.mu.Lock()
			tr.conns = append(tr.conns, qc)
			tr.mu.Unlock()
			tc := tls.Server(qc, tr.cert.Load())
			if err := tc.Handshake(); err != nil {
				nc.Close()
				return
			}
			s, err := derpfake.Relay{Key: tr.relay}.Accept(tc)
			if err != nil {
				tc.Close()
				return
			}
			tr.sessions <- s
		})
	})
	t.Cleanup(func() {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		for _, c := range tr.conns {
			c.Close()
		}
	})
	return tr
}

// queuedWrites gives nc's writes a queue, as a TCP send buffer would:
// over a bare net.Pipe a client that stops reading the server's flight to
// refuse its certificate wedges both sides until ConnectTimeout. The
// queue ends when a read fails (the client went away) or at Close.
func queuedWrites(nc net.Conn) net.Conn {
	q := &queuedConn{Conn: nc, q: make(chan []byte, 64)}
	go func() {
		for b := range q.q {
			if _, err := nc.Write(b); err != nil {
				q.end()
				return
			}
		}
	}()
	return q
}

type queuedConn struct {
	net.Conn
	mu     sync.Mutex
	q      chan []byte
	closed bool
}

func (c *queuedConn) end() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.q)
	}
}

func (c *queuedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	c.q <- append([]byte(nil), b...)
	return len(b), nil
}

func (c *queuedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.end()
	}
	return n, err
}

func (c *queuedConn) Close() error {
	c.end()
	return c.Conn.Close()
}

func (tr *tlsRig) serve(ca *tlstest.CA) { tr.cert.Store(ca.ServerConfig("derp.test")) }

func (tr *tlsRig) setMap() {
	region := wire.DERPRegion{ID: 900, Code: "t", Nodes: []wire.DERPNode{{Name: "a", HostName: "derp.test", Scheme: "https", Port: 443, PublicKey: tskey.FromNode(tr.relay.Public())}}}
	tr.c.SetDERPMap(derpMapOf(region))
}

// sessionNow is the session waiting, or nil.
func (tr *tlsRig) sessionNow() *derpfake.Session {
	synctest.Wait()
	select {
	case s := <-tr.sessions:
		return s
	default:
		return nil
	}
}

// DW-2.9: two Conns in one process, each with its own CA, verify their
// relay against that CA only: each refuses a relay with the other's
// certificate and accepts its own.
func TestP3_DW_2_9_RootsPerConn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		caA, caB := tlstest.NewCA(t, "A"), tlstest.NewCA(t, "B")
		a, b := newTLSRig(t), newTLSRig(t)
		if err := a.c.SetTLSRoots(caA.PEM); err != nil {
			t.Fatal(err)
		}
		if err := b.c.SetTLSRoots(caB.PEM); err != nil {
			t.Fatal(err)
		}
		a.serve(caB) // each relay first shows the other's certificate
		b.serve(caA)
		a.setMap()
		b.setMap()
		if a.sessionNow() != nil || b.sessionNow() != nil {
			t.Fatal("a Conn accepted a relay signed by the other Conn's CA")
		}
		for _, r := range []*tlsRig{a, b} {
			if st := r.c.Stats(); st.DERPConnects != 0 || !r.logs.Has("certificate signed by unknown authority") {
				t.Fatalf("stats %+v, logs %q; want a refused certificate", st, r.logs.Lines())
			}
		}
		a.serve(caA)
		b.serve(caB)
		time.Sleep(time.Minute) // past the reconnect backoff
		if a.sessionNow() == nil || b.sessionNow() == nil {
			t.Fatal("a Conn refused its own CA's relay")
		}
	})
}

// DW-2.9: other roots while DERP is open stop the client and start one
// with the new pool (a new session); equal roots change nothing; a
// refused PEM changes nothing either.
func TestP3_DW_2_9_RootsChangeRestartsDERP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		caA, caB := tlstest.NewCA(t, "A"), tlstest.NewCA(t, "B")
		r := newTLSRig(t)
		if err := r.c.SetTLSRoots(caA.PEM); err != nil {
			t.Fatal(err)
		}
		r.serve(caA)
		r.setMap()
		if r.sessionNow() == nil {
			t.Fatal("no session under CA A")
		}
		if err := r.c.SetTLSRoots(caA.PEM); err != nil {
			t.Fatal(err)
		}
		if err := r.c.SetTLSRoots([]byte("junk")); err == nil || !strings.HasPrefix(err.Error(), "connmgr: ") {
			t.Fatalf("SetTLSRoots(junk) = %v", err)
		}
		if s := r.sessionNow(); s != nil || r.c.Stats().DERPDisconnects != 0 {
			t.Fatalf("equal or refused roots restarted DERP: stats %+v", r.c.Stats())
		}
		r.serve(caB)
		if err := r.c.SetTLSRoots(caB.PEM); err != nil {
			t.Fatal(err)
		}
		if r.sessionNow() == nil || r.c.Stats().DERPDisconnects != 1 {
			t.Fatalf("new roots: no new session; stats %+v", r.c.Stats())
		}
		if !r.logs.Has("DERP client restarted with new TLS roots") {
			t.Fatalf("logs %q", r.logs.Lines())
		}
	})
}

// Roots set before any DERP client exists are used by the first one.
func TestRootsBeforeDERP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ca := tlstest.NewCA(t, "A")
		r := newTLSRig(t)
		r.serve(ca)
		r.setMap() // system roots: refused
		if r.sessionNow() != nil {
			t.Fatal("system roots accepted a private CA")
		}
		r.c.mu.Lock()
		r.c.stopDERP()
		r.c.mu.Unlock()
		if err := r.c.SetTLSRoots(ca.PEM); err != nil {
			t.Fatal(err)
		}
		r.c.mu.Lock()
		r.c.startDERP()
		r.c.mu.Unlock()
		if r.sessionNow() == nil {
			t.Fatal("the first client did not use the roots")
		}
	})
}

// DW-2.9: SetTLSRoots racing DERP dials (go test -race).
func TestP3_DW_2_9_SetTLSRootsDuringDials(t *testing.T) {
	ca := tlstest.NewCA(t, "A")
	var wg sync.WaitGroup
	synctest.Test(t, func(t *testing.T) {
		r := newTLSRig(t)
		r.serve(ca)
		r.setMap()
		for i := range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				pem := ca.PEM
				if i%2 == 1 {
					pem = nil
				}
				if err := r.c.SetTLSRoots(pem); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		synctest.Wait()
		for len(r.sessions) > 0 {
			<-r.sessions
		}
	})
}

// DW-2.9: no non-test code assigns derpclient's tlsConfig hook: it would
// leak one node's CA to every node in the process. It is unexported, so
// only derpclient's own files could assign it; the walk covers the whole
// module anyway and flags a tlsConfig assignment in package derpclient.
func TestP3_DW_2_9_NoProductionTLSConfigAssignment(t *testing.T) {
	root := filepath.Join("..", "..", "..", "..") // the module root
	fset := token.NewFileSet()
	var checked int
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "ref" || d.Name() == "bin" || strings.HasPrefix(d.Name(), ".")) && path != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		checked++
		if f.Name.Name != "derpclient" {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, lhs := range as.Lhs {
				name := ""
				switch x := lhs.(type) {
				case *ast.Ident:
					name = x.Name
				case *ast.SelectorExpr:
					name = x.Sel.Name
				}
				if name == "tlsConfig" {
					t.Errorf("%s: assigns tlsConfig", fset.Position(as.Pos()))
				}
			}
			return true
		})
		return nil
	})
	if err != nil || checked < 100 {
		t.Fatalf("walked %d files: %v", checked, err)
	}
}

