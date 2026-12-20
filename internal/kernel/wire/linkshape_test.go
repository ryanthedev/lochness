package wire

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// padded is prefix, then copies of elem separated by commas, then
// suffix, size bytes in all (to within one elem).
func padded(size int, prefix, elem, suffix string) string {
	n := (size - len(prefix) - len(suffix) + 1) / (len(elem) + 1)
	return prefix + strings.Repeat(elem+",", n-1) + elem + suffix
}

// hostileFrames are frames of exactly size bytes of JSON that cost an
// unchecked decoder far more than their size (plan 7 Phase 3 reviews):
// the first two were valid frames, decoding about 350 thousand nodes per
// MiB first.
func hostileFrames(size int) map[string][]byte {
	shapes := map[string]string{
		"dup key keepalive":  padded(size, `{"v":2,"epoch":1,"seq":1,"chunk":{"nodes":[`, `{}`, `]},"chunk":null,"keep_alive":true}`),
		"dup key chunk":      padded(size, `{"v":2,"epoch":1,"seq":1,"chunk":{"nodes":[`, `{}`, `],"nodes":[]}}`),
		"chunk of empties":   padded(size, `{"v":2,"epoch":1,"seq":1,"chunk":{"nodes":[`, `{}`, `]}}`),
		"unknown array":      padded(size, `{"v":2,"epoch":1,"seq":1,"keep_alive":true,"pad":[`, `{}`, `]}`),
		"endpoints":          padded(size, `{"v":2,"epoch":1,"seq":1,"upsert":{"rid":1,"endpoints":[`, `"1.2.3.4:5"`, `]}}`),
		"deep":               strings.Repeat("[", size/2) + strings.Repeat("]", size/2),
		"many arrays of 256": padded(size, `{"v":2,"epoch":1,"seq":1,"keep_alive":true,"pad":[`, "["+strings.Repeat("0,", 255)+"0]", `]}`),
		"escaped dup key":    padded(size, `{"v":2,"epoch":1,"seq":1,"\u0063hunk":{"nodes":[`, `{}`, `]},"chunk":null,"keep_alive":true}`),
		"other case dup key": padded(size, `{"v":2,"epoch":1,"seq":1,"Chunk":{"nodes":[`, `{}`, `]},"chunk":null,"keep_alive":true}`),
		"many keys":          padded(size, `{"v":2,"epoch":1,"seq":1,"keep_alive":true,`, `"k":0`, `}`),
	}
	out := map[string][]byte{}
	for name, s := range shapes {
		out[name] = frame(s)
	}
	return out
}

// A frame's JSON shape is checked before it is decoded: arrays, nesting,
// keys (lowercase ASCII, none twice: encoding/json would match "Chunk"
// and "chunk" to the chunk field and keep the last), and all array
// elements together. What a full chunk needs passes.
func TestP7_3_LinkShape(t *testing.T) {
	ok := []string{`{}`, `[]`, `{"a_1":[1,{"b":"x\"y"}],"c":null}`, ` { "v" : 2 , "w" : [ true , false ] } `,
		`[` + strings.Repeat("0,", linkShapeArray-1) + `0]`, `[[[[[[]]]]]]`, `"\\"`}
	for _, s := range ok {
		if err := checkLinkShape([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	keys := `{`
	for i := range linkShapeKeys + 1 {
		keys += `"k` + strings.Repeat("a", i) + `":0,`
	}
	bad := map[string]string{
		"long array":     `[` + strings.Repeat("0,", linkShapeArray) + `0]`,
		"elements":       `[` + strings.Repeat("["+strings.Repeat("0,", 255)+"0],", linkShapeElems/256) + `]`,
		"deep array":     `[[[[[[[]]]]]]]`,
		"deep object":    `{"a":{"a":{"a":{"a":{"a":{"a":{}}}}}}}`,
		"dup":            `{"a":1,"b":2,"a":3}`,
		"upper":          `{"A":1}`,
		"escape":         `{"\u0061":1}`,
		"non-ASCII":      `{"ſ":1}`,
		"empty key":      `{"":1}`,
		"keys":           strings.TrimSuffix(keys, ",") + `}`,
		"no key":         `{1:2}`,
		"no colon":       `{"a" 1}`,
		"unclosed":       `{"a":1`,
		"unclosed array": `[1`,
		"open string":    `{"a`,
		"open value":     `["a`,
		"bad in array":   `[{1}]`,
		"bad in object":  `{"a":{1}}`,
	}
	for name, s := range bad {
		if err := checkLinkShape([]byte(s)); !errors.Is(err, errShape) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, f := range hostileFrames(MaxLinkFrame) {
		if len(f) > 4+MaxLinkFrame {
			t.Fatalf("%s: %d bytes", name, len(f))
		}
		if _, err := ReadLinkMsg(bytes.NewReader(f)); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "JSON shape") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The request and the accept's answer are checked too.
	if _, err := ReadLinkRequest(bytes.NewReader(frame(`{"v":1,"route":"feed","route":"accept"}`))); !errors.Is(err, ErrMalformed) {
		t.Errorf("request: %v", err)
	}
	if _, err := ReadLinkResponse(bytes.NewReader(frame(`{"v":1,"route":"accept","Error":""}`))); !errors.Is(err, ErrMalformed) {
		t.Errorf("response: %v", err)
	}
}

// boundFrames are hostileFrames(MaxLinkFrame) and the costliest frames
// the shape check lets through: a full chunk at every limit, a keepalive
// padded with an unknown string, and a chunk of empty nodes with all the
// endpoints the element budget allows.
func boundFrames() map[string][]byte {
	frames := hostileFrames(MaxLinkFrame)
	var full bytes.Buffer
	WriteLinkMsg(&full, fullChunk())
	frames["full chunk"] = full.Bytes()
	frames["unknown string"] = frame(padded(MaxLinkFrame, `{"v":2,"epoch":1,"seq":1,"keep_alive":true,"pad":"`, `a`, `"}`))
	node := `{"rid":1,"endpoints":[` + strings.TrimSuffix(strings.Repeat(`"1.2.3.4:5",`, MaxLinkEndpoints), ",") + `]}`
	frames["empty nodes, all endpoints"] = frame(`{"v":2,"epoch":1,"seq":1,"chunk":{"nodes":[` + strings.TrimSuffix(strings.Repeat(node+",", MaxLinkChunk), ",") + `]}}`)
	return frames
}

// A hostile frame of MaxLinkFrame bytes costs at most a small multiple of
// its size to read and refuse (it was about 270 times its size: 282 MB
// for 1 MiB), and so do the costliest frames the shape check lets
// through. BenchmarkLinkFrame has the numbers frame by frame.
func TestP7_3_LinkFrameAllocBound(t *testing.T) {
	frames := boundFrames()
	size := 0
	for _, f := range frames {
		size += len(f)
	}
	r := testing.Benchmark(func(b *testing.B) {
		for b.Loop() {
			for _, f := range frames {
				ReadLinkMsg(bytes.NewReader(f))
			}
		}
	})
	t.Logf("%d frames of %d bytes: %d bytes allocated, %v", len(frames), size, r.AllocedBytesPerOp(), r.NsPerOp())
	if r.AllocedBytesPerOp() > 3*int64(size) {
		t.Fatalf("%d bytes allocated for %d bytes of frames", r.AllocedBytesPerOp(), size)
	}
}

func BenchmarkLinkFrame(b *testing.B) {
	for name, f := range boundFrames() {
		b.Run(strings.ReplaceAll(name, " ", "_"), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(f)))
			for b.Loop() {
				ReadLinkMsg(bytes.NewReader(f))
			}
		})
	}
}

// admit gets the length before any body byte is read; its error is
// returned as it is.
func TestP7_3_ReadLinkMsgAdmit(t *testing.T) {
	f := frame(`{"v":2,"epoch":1,"seq":1,"keep_alive":true}`)
	stop := errors.New("over budget")
	var got int
	r := bytes.NewReader(f)
	if _, err := ReadLinkMsgAdmit(r, func(n int) error { got = n; return stop }); err != stop || got != len(f)-4 || r.Len() != len(f)-4 {
		t.Fatalf("admit: %v, length %d, %d bytes left", err, got, r.Len())
	}
	if m, err := ReadLinkMsgAdmit(bytes.NewReader(f), func(int) error { return nil }); err != nil || !m.KeepAlive {
		t.Fatalf("admitted: %+v %v", m, err)
	}
	// A body cut short, at its start or later, is inside the envelope.
	for _, cut := range []int{4, 10} {
		if _, err := ReadLinkMsg(bytes.NewReader(f[:cut])); err != io.ErrUnexpectedEOF {
			t.Errorf("cut at %d: %v", cut, err)
		}
	}
}
