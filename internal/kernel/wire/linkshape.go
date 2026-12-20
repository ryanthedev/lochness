package wire

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Shape limits of a link envelope's JSON, checked before it is decoded
// (checkLinkShape). encoding/json builds every element of an array before
// Validate can count them, and keeps the last of a key given twice, so
// without them a 1 MiB frame of empty objects under a known array, then
// the same key again, decoded hundreds of thousands of nodes (about 25 ms
// and 280 MB) and still validated (plan 7 Phase 3 review).
const (
	// linkShapeDepth bounds nesting: a Chunk's endpoints are at depth 5
	// (message, chunk, nodes, node, endpoints); one more level is spare.
	linkShapeDepth = 6
	// linkShapeArray bounds one array (a Chunk's nodes are the longest).
	linkShapeArray = MaxLinkChunk
	// linkShapeElems bounds the array elements of one envelope: a full
	// Chunk with every node's endpoints at the limit.
	linkShapeElems = MaxLinkChunk * (1 + MaxLinkEndpoints)
	// linkShapeKeys bounds one object's keys (a LinkMsg has 11).
	linkShapeKeys = 32
)

var errShape = errors.New("JSON shape")

// readLinkFrame is readFrame for a link envelope: admit (nil = none) is
// given the length before the body is read (its error is returned as it
// is), the body is read into a buffer of exactly that length (a link
// envelope is small, and a peer's frame is admitted first), and its
// shape is checked (checkLinkShape) before it is decoded.
func readLinkFrame(r io.Reader, max int, admit func(n int) error, v any, validate func() error) error {
	n, err := readLength(r, max)
	if err != nil {
		return err
	}
	if admit != nil {
		if err := admit(n); err != nil {
			return err
		}
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err == io.EOF {
		return io.ErrUnexpectedEOF // inside the envelope
	} else if err != nil {
		return err
	}
	if err := checkLinkShape(b); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return decodeFrame(b, v, validate)
}

// checkLinkShape checks, without allocating, that b's JSON nests at most
// linkShapeDepth deep, that no array has more than linkShapeArray
// elements and all of them together no more than linkShapeElems, and that
// every object has at most linkShapeKeys keys, none twice, each of
// lowercase ASCII letters, digits and underscores only (what every link
// field's name is: encoding/json matches keys case-insensitively and
// after unescaping, so a key in another case or escaped could repeat a
// field unseen). It checks only what valid JSON would decode to; whether
// b is valid JSON at all is left to the decoder.
func checkLinkShape(b []byte) error {
	s := shapeScan{b: b}
	if err := s.value(0); err != nil {
		return fmt.Errorf("%w: %w", errShape, err)
	}
	return nil
}

// shapeScan walks one JSON value (checkLinkShape).
type shapeScan struct {
	b     []byte
	i     int // the next byte
	elems int // array elements so far
}

func (s *shapeScan) space() {
	for s.i < len(s.b) && (s.b[s.i] == ' ' || s.b[s.i] == '\t' || s.b[s.i] == '\n' || s.b[s.i] == '\r') {
		s.i++
	}
}

// at reports whether the next byte (after white space) is c, and takes it
// when it is.
func (s *shapeScan) at(c byte) bool {
	s.space()
	if s.i < len(s.b) && s.b[s.i] == c {
		s.i++
		return true
	}
	return false
}

// value walks the value at s.i, at nesting depth (the levels around it).
func (s *shapeScan) value(depth int) error {
	switch {
	case s.at('{'):
		return s.object(depth + 1)
	case s.at('['):
		return s.array(depth + 1)
	case s.at('"'):
		_, err := s.str()
		return err
	}
	// A number, true, false or null: up to the next delimiter.
	for s.i < len(s.b) && strings.IndexByte(",]} \t\r\n", s.b[s.i]) < 0 {
		s.i++
	}
	return nil
}

// str walks a string whose opening quote is taken and returns its raw
// bytes (escapes as they are).
func (s *shapeScan) str() ([]byte, error) {
	start := s.i
	for s.i < len(s.b) {
		switch s.b[s.i] {
		case '\\':
			s.i += 2
		case '"':
			s.i++
			return s.b[start : s.i-1], nil
		default:
			s.i++
		}
	}
	return nil, errors.New("unterminated string")
}

func (s *shapeScan) object(depth int) error {
	if depth > linkShapeDepth {
		return fmt.Errorf("nested deeper than %d", linkShapeDepth)
	}
	if s.at('}') {
		return nil
	}
	var keys [linkShapeKeys][]byte
	for n := 0; ; n++ {
		if !s.at('"') {
			return errors.New("object key expected")
		}
		k, err := s.str()
		switch {
		case err != nil:
			return err
		case n == linkShapeKeys:
			return fmt.Errorf("an object with more than %d keys", linkShapeKeys)
		case !linkKey(k):
			return fmt.Errorf("key %q is not lowercase ASCII letters, digits and underscores", k)
		}
		for _, o := range keys[:n] {
			if bytes.Equal(o, k) {
				return fmt.Errorf("key %q given twice", k)
			}
		}
		keys[n] = k
		if !s.at(':') {
			return errors.New("colon expected")
		}
		if err := s.value(depth); err != nil {
			return err
		}
		if !s.at(',') {
			return s.close('}')
		}
	}
}

func (s *shapeScan) array(depth int) error {
	if depth > linkShapeDepth {
		return fmt.Errorf("nested deeper than %d", linkShapeDepth)
	}
	if s.at(']') {
		return nil
	}
	for n := 1; ; n++ {
		s.elems++
		switch {
		case n > linkShapeArray:
			return fmt.Errorf("an array of more than %d elements", linkShapeArray)
		case s.elems > linkShapeElems:
			return fmt.Errorf("more than %d array elements in all", linkShapeElems)
		}
		if err := s.value(depth); err != nil {
			return err
		}
		if !s.at(',') {
			return s.close(']')
		}
	}
}

// close takes the closing c of an object or array.
func (s *shapeScan) close(c byte) error {
	if !s.at(c) {
		return fmt.Errorf("%q expected", c)
	}
	return nil
}

// linkKey reports whether k is a non-empty key of lowercase ASCII
// letters, digits and underscores.
func linkKey(k []byte) bool {
	for _, c := range k {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return len(k) > 0
}
