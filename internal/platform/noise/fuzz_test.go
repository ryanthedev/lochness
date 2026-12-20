package noise

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// FuzzRespond feeds arbitrary first messages to the responder. Anything
// but a valid msg1 must fail with ErrHandshake and write nothing.
func FuzzRespond(f *testing.F) {
	msg1, _, _, _ := golden(f)
	f.Add(msg1)
	f.Add(msg1[:95])
	f.Add(make([]byte, 96))
	f.Fuzz(func(t *testing.T, m []byte) {
		w := &fakeConn{}
		c, err := Respond(context.Background(), w, m, serverOpts(t))
		if err != nil {
			if !errors.Is(err, ErrHandshake) || len(w.writes) != 0 {
				t.Fatalf("err %v, %d writes", err, len(w.writes))
			}
			return
		}
		if !bytes.Equal(m, msg1) || len(w.written()) != headerSize+msg2Size || c.Peer().IsZero() {
			t.Fatalf("accepted a non-golden msg1 %x", m)
		}
	})
}

// FuzzRead feeds an arbitrary byte stream to an established Conn's Read.
// It must never panic, and must deliver only what the peer encrypted.
func FuzzRead(f *testing.F) {
	_, _, cli, _ := golden(f)
	w := &fakeConn{}
	cli.conn = w
	for _, m := range []string{"hello", "", "a longer message spanning a few more bytes"} {
		cli.Write([]byte(m))
	}
	f.Add(w.written())
	f.Add(w.writes[0])
	f.Add([]byte{0, 15})
	f.Add([]byte{0xff, 0xff, 1, 2, 3})
	f.Fuzz(func(t *testing.T, stream []byte) {
		_, _, _, srv := golden(t)
		feed(srv, stream)
		var got []byte
		buf := make([]byte, 13)
		for {
			n, err := srv.Read(buf)
			got = append(got, buf[:n]...)
			if err != nil {
				break
			}
		}
		if !bytes.HasPrefix([]byte("helloa longer message spanning a few more bytes"), got) {
			t.Fatalf("delivered %q from a forged stream", got)
		}
	})
}
