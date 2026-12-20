package packetfilter

import (
	"errors"
	"slices"
	"testing"
)

// Inject writes to the TUN of the last Wrap at InjectOffset, past the
// rules (a deny-all filter) and the LocalService; before any Wrap it
// fails with ErrNoTUN, and a TUN write error is returned.
func TestInject(t *testing.T) {
	s := &svc{}
	f := New(Options{LocalService: s})
	f.SetRules(enforce(), self)
	pkt := ip4("100.127.255.254", self4, 17, 0, udp(40000, 53)) // to port 53: the service would take it
	if err := f.Inject(pkt); !errors.Is(err, ErrNoTUN) {
		t.Fatalf("Inject before Wrap: %v", err)
	}
	old, dev := &fakeTUN{}, &fakeTUN{}
	f.Wrap(old)
	f.Wrap(dev)
	if err := f.Inject(pkt); err != nil {
		t.Fatal(err)
	}
	if len(old.writes) != 0 || len(dev.writes) != 1 || !slices.Equal(dev.writes[0], pkt) || s.in != 0 {
		t.Fatalf("old TUN %d writes, new %v, service saw %d", len(old.writes), dev.writes, s.in)
	}
	if st := f.Stats(); st.Dropped != 0 || st.Consumed != 0 {
		t.Fatalf("an injected packet was filtered: %+v", st)
	}
	dev.writeErr = errors.New("tun gone")
	if err := f.Inject(pkt); err == nil || err.Error() != "packetfilter: inject: tun gone" {
		t.Fatalf("Inject on a failing TUN: %v", err)
	}
}
