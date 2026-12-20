package derpclient

import (
	"testing"

	"tailscale.com/types/key"
)

// A full queue drops its oldest packet; Pop returns packets in order,
// copies them out, and reports a packet too long for dst as n = -1.
func TestQueueDropsOldest(t *testing.T) {
	q := NewQueue(3, 4)
	a, b := key.NewNode().Public(), key.NewNode().Public()
	if _, _, ok := q.Pop(make([]byte, 8)); ok {
		t.Fatal("Pop of an empty queue")
	}
	for i := range 5 {
		q.Push(a, []byte{byte(i)})
	}
	if q.Len() != 3 || q.Cap() != 3 || q.Drops() != 2 {
		t.Fatalf("len %d cap %d drops %d", q.Len(), q.Cap(), q.Drops())
	}
	select {
	case <-q.Ready():
	default:
		t.Fatal("no ready token after Push")
	}
	buf := make([]byte, 8)
	for want := 2; want < 5; want++ {
		k, n, ok := q.Pop(buf)
		if !ok || k != a || n != 1 || buf[0] != byte(want) {
			t.Fatalf("Pop = %v %d %v %v, want packet %d", k, n, ok, buf[:1], want)
		}
	}
	// A slot grows to a packet larger than its initial size, and keeps it.
	big := make([]byte, 100)
	big[99] = 7
	q.Push(b, big)
	if k, n, ok := q.Pop(make([]byte, 10)); !ok || k != b || n != -1 {
		t.Fatalf("too long for dst: %v %d %v", k, n, ok)
	}
	q.Push(b, big)
	if _, n, _ := q.Pop(buf[:0:0]); n != -1 {
		t.Fatal("zero-length dst accepted a packet")
	}
	dst := make([]byte, 200)
	q.Push(b, big)
	if _, n, _ := q.Pop(dst); n != 100 || dst[99] != 7 {
		t.Fatalf("n %d", n)
	}
	if NewQueue(0, 0).Cap() != 1 {
		t.Fatal("a queue needs a slot")
	}
}

// Push never blocks on Ready: one token stands for any number of pushes.
func TestQueueReadyCoalesces(t *testing.T) {
	q := NewQueue(8, 16)
	for range 8 {
		q.Push(key.NodePublic{}, []byte("x"))
	}
	<-q.Ready()
	select {
	case <-q.Ready():
		t.Fatal("second token")
	default:
	}
}

// PushIfRoom fills free slots and refuses a full queue without dropping
// anything; Push then still drops the oldest.
func TestQueuePushIfRoom(t *testing.T) {
	q := NewQueue(2, 4)
	a := key.NewNode().Public()
	for i := range 2 {
		if !q.PushIfRoom(a, []byte{byte(i)}) {
			t.Fatalf("push %d refused with a free slot", i)
		}
	}
	<-q.Ready()
	if q.PushIfRoom(a, []byte{9}) || q.Len() != 2 || q.Drops() != 0 {
		t.Fatalf("full queue: len %d drops %d", q.Len(), q.Drops())
	}
	select {
	case <-q.Ready():
		t.Fatal("ready token for a refused push")
	default:
	}
	q.Push(a, []byte{2})
	buf := make([]byte, 4)
	for want := 1; want <= 2; want++ {
		if _, n, ok := q.Pop(buf); !ok || n != 1 || buf[0] != byte(want) {
			t.Fatalf("Pop = %d %v %v, want packet %d", n, ok, buf[:1], want)
		}
	}
	if q.Drops() != 1 {
		t.Fatalf("drops %d", q.Drops())
	}
}
