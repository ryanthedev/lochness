package packetfilter

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// tcpService is a LocalService that is an in-tunnel TCP stack on port
// (wireguard-go's netstack standing in for servicestack, which this
// package may not import): it takes TCP to port, and a goroutine sends
// the stack's packets back with InjectOutboundWait, as servicestack does.
type tcpService struct {
	dev  tun.Device
	port uint16
}

func (s *tcpService) Outbound([]byte) bool { return false }

func (s *tcpService) Inbound(pkt []byte) bool {
	if l4 := l4Of(pkt); len(l4) < 20 || l4[2] != byte(s.port>>8) || l4[3] != byte(s.port) {
		return false
	}
	_, err := s.dev.Write([][]byte{append(make([]byte, offset), pkt...)}, offset)
	return err == nil
}

// l4Of is pkt's TCP header (IPv4 without options or IPv6 without
// extension headers), or nil.
func l4Of(pkt []byte) []byte {
	switch {
	case len(pkt) >= 40 && pkt[0]>>4 == 4 && pkt[9] == 6:
		return pkt[20:]
	case len(pkt) >= 60 && pkt[0]>>4 == 6 && pkt[6] == 6:
		return pkt[40:]
	}
	return nil
}

func (s *tcpService) pump(ctx context.Context, f *Filter, dropped *atomic.Int64) {
	b, sizes := readBufs(1, 1280)
	for {
		n, err := s.dev.Read(b, sizes, offset)
		if err != nil {
			return
		}
		if n == 1 && f.InjectOutboundWait(ctx, b[0][offset:offset+sizes[0]]) != nil {
			dropped.Add(1)
		}
	}
}

// wireguard moves packets between the filter's wrapper (the target
// node's TUN side) and the peer's device, as wireguard-go and the
// tunnel would: the wrapper's Read goes to the peer, the peer's packets
// go to the wrapper's Write.
func wireguard(t *testing.T, w, peer tun.Device) {
	go func() {
		b, sizes := readBufs(1, 1280)
		for {
			n, err := w.Read(b, sizes, offset)
			if err != nil {
				return
			}
			for i := range n {
				if sizes[i] > 0 {
					peer.Write([][]byte{bytes.Clone(b[i][:offset+sizes[i]])}, offset)
				}
			}
		}
	}()
	go func() {
		b, sizes := readBufs(1, 1280)
		for {
			n, err := peer.Read(b, sizes, offset)
			if err != nil {
				return
			}
			if n == 1 {
				if _, err := w.Write([][]byte{bytes.Clone(b[0][:offset+sizes[0]])}, offset); err != nil {
					t.Errorf("Write: %v", err)
				}
			}
		}
	}()
}

// DW-1.1 (macOS utun inject path): on a utun-shaped TUN (one packet per
// Read, the 4-byte family header, a pollable fd) with injection on
// demand and the reader parked in the device, a TCP service behind the
// filter's LocalService carries 10 MiB each way over IPv4 and over IPv6
// intact, its replies leaving only through InjectOutboundWait while the
// OS sends nothing; nothing of it reaches the OS; the enforcing filter
// admits the service's port only.
func TestDW_1_1_UtunInjectBulk(t *testing.T) {
	svcDev, svcNet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(self4), netip.MustParseAddr(self6)}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer svcDev.Close()
	peerDev, peerNet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(peerA), netip.MustParseAddr(peerA6)}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer peerDev.Close()
	s := &tcpService{dev: svcDev, port: 22}
	f := New(Options{LocalService: s, InjectOnDemand: true, MTU: 1280})
	f.SetRules(enforce(tcpRule(22, peerA+"/32", peerA6+"/128")), self)
	dev := newFileTUN(t)
	w := f.Wrap(dev)
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var dropped atomic.Int64
	go s.pump(ctx, f, &dropped)
	wireguard(t, w, peerDev)
	time.Sleep(20 * time.Millisecond) // the target's reader parks in the device
	release := f.HoldOutbound()
	defer release()
	for _, a := range []string{self4, self6} {
		ln, err := svcNet.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(a), 22))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			io.Copy(c, c)
			c.(interface{ CloseWrite() error }).CloseWrite()
		}()
		dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
		c, err := peerNet.DialContextTCPAddrPort(dctx, netip.AddrPortFrom(netip.MustParseAddr(a), 22))
		dcancel()
		if err != nil {
			t.Fatalf("dial %s:22: %v", a, err)
		}
		data := make([]byte, 10<<20)
		rand.Read(data)
		start := time.Now()
		go func() { c.Write(data); c.CloseWrite() }()
		c.SetReadDeadline(time.Now().Add(60 * time.Second))
		got, err := io.ReadAll(c)
		if err != nil || sha256.Sum256(got) != sha256.Sum256(data) {
			t.Fatalf("%s: %d of %d bytes back (%v)", a, len(got), len(data), err)
		}
		t.Logf("%s: 10 MiB echoed in %v", a, time.Since(start))
		c.Close()
		ln.Close()
	}
	if n := dropped.Load(); n != 0 {
		t.Errorf("%d injected packets dropped", n)
	}
	if st := f.Stats(); st.DroppedDenied != 0 || st.DroppedMalformed != 0 || st.Consumed == 0 {
		t.Errorf("stats %+v", st)
	}
	dev.os.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, err := dev.os.Read(make([]byte, 2048)); err == nil {
		t.Errorf("the OS got a %d-byte packet", n)
	}
}
