package derpclient

import (
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/types/key"
)

// Queue is a bounded packet queue that drops its oldest packet when full.
// It holds a fixed number of slots made at NewQueue; a slot's buffer grows
// to the largest packet it has held and is reused, so a full queue never
// takes more memory than its slots and Push never blocks. Safe for any
// number of producers and consumers.
type Queue struct {
	mu    sync.Mutex
	slots []slot
	head  int // the oldest packet
	n     int // packets held
	drops atomic.Uint64
	ready chan struct{} // holds a token while packets may be waiting
}

type slot struct {
	key key.NodePublic
	buf []byte
	at  time.Time
}

// NewQueue returns a queue of n slots (at least 1), each with capacity
// for a packet of slotSize bytes before it grows.
func NewQueue(n, slotSize int) *Queue {
	q := &Queue{slots: make([]slot, max(n, 1)), ready: make(chan struct{}, 1)}
	for i := range q.slots {
		q.slots[i].buf = make([]byte, 0, slotSize)
	}
	return q
}

// Push copies p, from or to k, into the queue, first dropping the oldest
// packet when the queue is full.
func (q *Queue) Push(k key.NodePublic, p []byte) { q.push(k, p, true) }

// PushIfRoom copies p into the queue only when a slot is free, and
// reports whether it did; it never drops a queued packet.
func (q *Queue) PushIfRoom(k key.NodePublic, p []byte) bool { return q.push(k, p, false) }

func (q *Queue) push(k key.NodePublic, p []byte, evict bool) bool {
	q.mu.Lock()
	if q.n == len(q.slots) {
		if !evict {
			q.mu.Unlock()
			return false
		}
		q.head = (q.head + 1) % len(q.slots)
		q.n--
		q.drops.Add(1)
	}
	s := &q.slots[(q.head+q.n)%len(q.slots)]
	s.key, s.buf, s.at = k, append(s.buf[:0], p...), time.Now().Round(0)
	q.n++
	q.mu.Unlock()
	select {
	case q.ready <- struct{}{}:
	default:
	}
	return true
}

// Pop removes the oldest packet and copies it into dst. ok is false when
// the queue is empty. A packet longer than dst is removed and n is -1.
func (q *Queue) Pop(dst []byte) (k key.NodePublic, n int, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.n == 0 {
		return key.NodePublic{}, 0, false
	}
	s := &q.slots[q.head]
	q.head = (q.head + 1) % len(q.slots)
	q.n--
	if len(s.buf) > len(dst) {
		return s.key, -1, true
	}
	return s.key, copy(dst, s.buf), true
}

// DropOlderThan discards queued packets older than maxAge (used on DERP
// reconnect so minutes-old WireGuard handshakes do not burst FIFO).
func (q *Queue) DropOlderThan(maxAge time.Duration) int {
	cutoff := time.Now().Round(0).Add(-maxAge)
	q.mu.Lock()
	defer q.mu.Unlock()
	dropped := 0
	for q.n > 0 && q.slots[q.head].at.Before(cutoff) {
		q.head = (q.head + 1) % len(q.slots)
		q.n--
		dropped++
	}
	return dropped
}

// Ready has a value after a Push; a consumer that found the queue empty
// waits on it, then pops again.
func (q *Queue) Ready() <-chan struct{} { return q.ready }

// Len is the number of packets held.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.n
}

// Cap is the number of slots.
func (q *Queue) Cap() int { return len(q.slots) }

// Drops is the number of packets dropped to make room since NewQueue.
func (q *Queue) Drops() uint64 { return q.drops.Load() }
