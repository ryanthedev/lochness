package connmgr

import (
	"net"
	"os"
	"sync"
	"testing"
)

// The interface-list seams are replaced once, before any test, by
// functions that call the current fake under a lock (the OS list when
// none is set): a Conn's probe loop lists interfaces on its own
// goroutine, so a test may not assign the seams while one runs.
var fakes struct {
	sync.Mutex
	list  func() ([]net.Interface, error)
	addrs func(*net.Interface) ([]net.Addr, error)
}

func TestMain(m *testing.M) {
	osList, osAddrs := listInterfaces, interfaceAddrs
	listInterfaces = func() ([]net.Interface, error) {
		fakes.Lock()
		f := fakes.list
		fakes.Unlock()
		if f == nil {
			return osList()
		}
		return f()
	}
	interfaceAddrs = func(i *net.Interface) ([]net.Addr, error) {
		fakes.Lock()
		f := fakes.addrs
		fakes.Unlock()
		if f == nil {
			return osAddrs(i)
		}
		return f(i)
	}
	os.Exit(m.Run())
}

// setList and setAddrs install a fake for one test.
func setList(t testing.TB, f func() ([]net.Interface, error)) {
	fakes.Lock()
	fakes.list = f
	fakes.Unlock()
	t.Cleanup(func() { fakes.Lock(); fakes.list = nil; fakes.Unlock() })
}

func setAddrs(t testing.TB, f func(*net.Interface) ([]net.Addr, error)) {
	fakes.Lock()
	fakes.addrs = f
	fakes.Unlock()
	t.Cleanup(func() { fakes.Lock(); fakes.addrs = nil; fakes.Unlock() })
}
